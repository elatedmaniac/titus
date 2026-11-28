-- The congress store: everyone who served in the House or Senate since the 100th Congress
-- (1987), their terms, parties, committees, caucuses and roll-call votes. Postgres is the
-- system of record; the Neo4j graph (congress-graph) is rebuilt from these tables.
--
-- Every fact table carries source_id and load_id. A load writes into the `staging` schema
-- (same tables, created by the sync job with LIKE ... INCLUDING ALL), is validated, then
-- swapped into `congress` in one transaction. Idempotent: run at every sync start.

CREATE SCHEMA IF NOT EXISTS congress;
SET search_path = congress;

CREATE TABLE IF NOT EXISTS sources (
    source_id   text PRIMARY KEY,                 -- e.g. 'congress-legislators', 'voteview'
    name        text NOT NULL,
    url         text NOT NULL,
    license     text NOT NULL,                    -- 'public domain', 'non-commercial research', ...
    commercial  boolean NOT NULL DEFAULT true,    -- false: answers must cite the restriction
    notes       text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS loads (
    load_id      bigserial PRIMARY KEY,
    job          text NOT NULL,
    source_id    text NOT NULL REFERENCES sources,
    started_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    status       text NOT NULL DEFAULT 'running'
                 CHECK (status IN ('running', 'ok', 'unchanged', 'refused', 'failed')),
    rows_in      integer NOT NULL DEFAULT 0,
    rows_changed integer NOT NULL DEFAULT 0,
    checksum     text NOT NULL DEFAULT '',        -- sha256 of the source bytes
    reason       text NOT NULL DEFAULT ''         -- why refused/failed
);
CREATE INDEX IF NOT EXISTS loads_job_ok ON loads (job, finished_at DESC) WHERE status IN ('ok', 'unchanged');

-- What is and is not known: a gap is a row with known = false, so "no record" can be told
-- apart from "not a member".
CREATE TABLE IF NOT EXISTS coverage (
    source_id     text NOT NULL REFERENCES sources,
    kind          text NOT NULL,                  -- 'committee_assignment', 'caucus_membership', ...
    chamber       text NOT NULL CHECK (chamber IN ('house', 'senate', 'both')),
    congress_from smallint NOT NULL,
    congress_to   smallint NOT NULL,
    known         boolean NOT NULL DEFAULT true,
    note          text NOT NULL DEFAULT '',
    PRIMARY KEY (source_id, kind, chamber, congress_from)
);

-- Rows a load could not tie to exactly one member. Never guessed.
CREATE TABLE IF NOT EXISTS unmatched (
    load_id  bigint NOT NULL REFERENCES loads,
    kind     text NOT NULL,
    raw      jsonb NOT NULL,
    reason   text NOT NULL
);

CREATE TABLE IF NOT EXISTS congress_session (
    congress   smallint PRIMARY KEY,
    start_date date NOT NULL,
    end_date   date NOT NULL
);

CREATE TABLE IF NOT EXISTS member (
    bioguide      text PRIMARY KEY,
    icpsr         integer,
    fec_ids       text[] NOT NULL DEFAULT '{}',
    govtrack      integer,
    lis           text,
    thomas        text,
    opensecrets   text,
    votesmart     integer,
    wikipedia     text,
    ballotpedia   text,
    first         text NOT NULL,
    middle        text,
    last          text NOT NULL,
    suffix        text,
    nickname      text,
    official_full text NOT NULL,
    birthday      date,
    gender        text,
    current       boolean NOT NULL,
    source_id     text NOT NULL REFERENCES sources,
    load_id       bigint NOT NULL REFERENCES loads
);
CREATE INDEX IF NOT EXISTS member_icpsr ON member (icpsr);
CREATE INDEX IF NOT EXISTS member_last ON member (lower(last));

CREATE TABLE IF NOT EXISTS member_name (
    bioguide text NOT NULL REFERENCES member ON DELETE CASCADE,
    name     text NOT NULL,                        -- lowercased words, for search
    kind     text NOT NULL,                        -- official|first_last|nickname_last|other
    PRIMARY KEY (bioguide, name, kind)
);
CREATE INDEX IF NOT EXISTS member_name_name ON member_name (name);

CREATE TABLE IF NOT EXISTS term (
    bioguide     text NOT NULL REFERENCES member ON DELETE CASCADE,
    chamber      text NOT NULL CHECK (chamber IN ('house', 'senate')),
    state        char(2) NOT NULL,
    district     smallint,                        -- house only; 0 = at-large
    senate_class smallint,
    start_date   date NOT NULL,
    end_date     date NOT NULL,
    party        text,
    caucus_party text,                            -- who an independent caucuses with
    how          text,                            -- appointment, special-election, ...
    url          text,
    source_id    text NOT NULL REFERENCES sources,
    load_id      bigint NOT NULL REFERENCES loads,
    PRIMARY KEY (bioguide, chamber, start_date)
);
CREATE INDEX IF NOT EXISTS term_dates ON term (chamber, start_date, end_date);
CREATE INDEX IF NOT EXISTS term_state ON term (state, chamber, district);

CREATE TABLE IF NOT EXISTS party_affiliation (
    bioguide   text NOT NULL REFERENCES member ON DELETE CASCADE,
    party      text NOT NULL,
    start_date date NOT NULL,
    end_date   date NOT NULL,
    source_id  text NOT NULL REFERENCES sources,
    load_id    bigint NOT NULL REFERENCES loads,
    PRIMARY KEY (bioguide, start_date)
);

CREATE TABLE IF NOT EXISTS leadership_role (
    bioguide   text NOT NULL REFERENCES member ON DELETE CASCADE,
    title      text NOT NULL,
    chamber    text NOT NULL,
    start_date date NOT NULL,
    end_date   date,
    source_id  text NOT NULL REFERENCES sources,
    load_id    bigint NOT NULL REFERENCES loads,
    PRIMARY KEY (bioguide, title, start_date)
);

CREATE TABLE IF NOT EXISTS social_account (
    bioguide    text NOT NULL REFERENCES member ON DELETE CASCADE,
    platform    text NOT NULL,                    -- twitter|youtube|instagram|facebook|mastodon
    handle      text NOT NULL,
    platform_id text,
    seen_first  date NOT NULL,
    seen_last   date NOT NULL,
    source_id   text NOT NULL REFERENCES sources,
    load_id     bigint NOT NULL REFERENCES loads,
    PRIMARY KEY (bioguide, platform, handle)
);

CREATE TABLE IF NOT EXISTS committee (
    committee_id   text PRIMARY KEY,              -- thomas id: 'SSAS', subcommittee 'SSAS13'
    chamber        text NOT NULL CHECK (chamber IN ('house', 'senate', 'joint')),
    name           text NOT NULL,
    parent_id      text REFERENCES committee,
    type           text NOT NULL DEFAULT '',
    jurisdiction   text NOT NULL DEFAULT '',
    url            text,
    first_congress smallint,
    last_congress  smallint,                      -- NULL: current
    source_id      text NOT NULL REFERENCES sources,
    load_id        bigint NOT NULL REFERENCES loads
);

CREATE TABLE IF NOT EXISTS committee_name (
    committee_id text NOT NULL REFERENCES committee ON DELETE CASCADE,
    congress     smallint NOT NULL,
    name         text NOT NULL,
    PRIMARY KEY (committee_id, congress)
);

CREATE TABLE IF NOT EXISTS committee_assignment (
    bioguide     text NOT NULL REFERENCES member ON DELETE CASCADE,
    committee_id text NOT NULL REFERENCES committee,
    congress     smallint NOT NULL,
    start_date   date,
    end_date     date,
    rank         smallint,
    title        text,                            -- Chairman, Ranking Member, ...
    party_side   text,                            -- majority|minority
    confidence   text NOT NULL CHECK (confidence IN ('exact', 'matched_by_name')),
    source_id    text NOT NULL REFERENCES sources,
    load_id      bigint NOT NULL REFERENCES loads,
    PRIMARY KEY (bioguide, committee_id, congress, source_id)
);
CREATE INDEX IF NOT EXISTS assignment_committee ON committee_assignment (committee_id, congress);

CREATE TABLE IF NOT EXISTS caucus (
    caucus_id text PRIMARY KEY,                   -- 'cbc', 'freedom', ...
    name      text NOT NULL,
    chamber   text NOT NULL CHECK (chamber IN ('house', 'senate', 'both')),
    alignment text NOT NULL DEFAULT '',           -- democratic|republican|bipartisan
    url       text
);

CREATE TABLE IF NOT EXISTS caucus_membership (
    bioguide   text NOT NULL REFERENCES member ON DELETE CASCADE,
    caucus_id  text NOT NULL REFERENCES caucus,
    congress   smallint NOT NULL,
    as_of      date,
    role       text,
    confidence text NOT NULL CHECK (confidence IN ('exact', 'matched_by_name')),
    source_id  text NOT NULL REFERENCES sources,
    load_id    bigint NOT NULL REFERENCES loads,
    PRIMARY KEY (bioguide, caucus_id, congress, source_id)
);
CREATE INDEX IF NOT EXISTS caucus_membership_caucus ON caucus_membership (caucus_id, congress);

CREATE TABLE IF NOT EXISTS bill (
    bill_id          text PRIMARY KEY,            -- 'hr1-119', the reasoner's bill:hr1-119
    congress         smallint NOT NULL,
    type             text NOT NULL,               -- hr|s|hjres|sjres|hconres|sconres|hres|sres
    number           integer NOT NULL,
    title            text,
    short_title      text,
    sponsor_bioguide text,
    introduced       date,
    latest_action    text,
    status           text,
    policy_area      text,
    source_id        text NOT NULL REFERENCES sources,
    load_id          bigint NOT NULL REFERENCES loads
);

CREATE TABLE IF NOT EXISTS bill_subject (
    bill_id text NOT NULL REFERENCES bill ON DELETE CASCADE,
    subject text NOT NULL,
    PRIMARY KEY (bill_id, subject)
);

CREATE TABLE IF NOT EXISTS bill_cosponsor (
    bill_id   text NOT NULL REFERENCES bill ON DELETE CASCADE,
    bioguide  text NOT NULL,
    date      date,
    withdrawn date,
    PRIMARY KEY (bill_id, bioguide)
);

CREATE TABLE IF NOT EXISTS bill_committee (
    bill_id      text NOT NULL REFERENCES bill ON DELETE CASCADE,
    committee_id text NOT NULL,
    PRIMARY KEY (bill_id, committee_id)
);

CREATE TABLE IF NOT EXISTS rollcall (
    rollcall_id text PRIMARY KEY,                 -- 'h119-123'
    congress    smallint NOT NULL,
    chamber     text NOT NULL CHECK (chamber IN ('house', 'senate')),
    number      integer NOT NULL,
    date        date NOT NULL,
    question    text,
    result      text,
    bill_id     text,                             -- NULL for procedural votes
    description text,
    yea         smallint,
    nay         smallint,
    source_id   text NOT NULL REFERENCES sources,
    load_id     bigint NOT NULL REFERENCES loads
);
CREATE INDEX IF NOT EXISTS rollcall_bill ON rollcall (bill_id);
CREATE INDEX IF NOT EXISTS rollcall_date ON rollcall (date);

-- About 10 million rows for the 100th-119th Congresses, so partitioned by congress: a reload
-- replaces one partition (sync creates congress-numbered partitions as needed).
CREATE TABLE IF NOT EXISTS vote (
    congress    smallint NOT NULL,
    rollcall_id text NOT NULL,
    bioguide    text NOT NULL,
    position    text NOT NULL CHECK (position IN ('Yea', 'Nay', 'Present', 'Not Voting')),
    PRIMARY KEY (congress, rollcall_id, bioguide)
) PARTITION BY LIST (congress);

-- Added after the first release: Voteview's session and the clerk's own roll-call number
-- (congress.gov numbers votes per session; Voteview numbers them across the Congress).
ALTER TABLE rollcall ADD COLUMN IF NOT EXISTS session smallint;
ALTER TABLE rollcall ADD COLUMN IF NOT EXISTS clerk_number integer;

INSERT INTO sources (source_id, name, url, license, commercial, notes) VALUES
  ('congress-legislators', 'unitedstates/congress-legislators',
   'https://unitedstates.github.io/congress-legislators/', 'public domain (CC0)', true, ''),
  ('congress-legislators-history', 'congress-legislators committee-membership git history',
   'https://github.com/unitedstates/congress-legislators', 'public domain (CC0)', true,
   'committee-membership-current.yaml as of each Congress'),
  ('voteview', 'Voteview: Congressional Roll-Call Votes Database', 'https://voteview.com/data',
   'free use with citation (Lewis et al.)', true, ''),
  ('govinfo-billstatus', 'GovInfo BILLSTATUS bulk data', 'https://www.govinfo.gov/bulkdata/BILLSTATUS',
   'public domain (US government work)', true, '108th Congress onward'),
  ('govinfo-cdir', 'Official Congressional Directory', 'https://www.govinfo.gov/app/collection/cdir',
   'public domain (US government work)', true, 'committee sections parsed by name'),
  ('stewart-woon', 'Stewart and Woon, Congressional Committee Assignments',
   'https://web.mit.edu/cstewart/www/data/data_page.html', 'research data, cite Stewart and Woon', true, ''),
  ('nelson', 'Nelson, Committees in the U.S. Congress', 'https://web.mit.edu/cstewart/www/data/data_page.html',
   'research data, as is', true, ''),
  ('cdtf-factions', 'Congressional Data Task Force, Member Data by Faction',
   'https://congressionaldata.org/presenting-caucus-membership-as-data', 'not stated', true,
   'hand-built snapshot; Freedom Caucus from secondary reports'),
  ('victor-caucus', 'Jennifer Victor, caucus membership', 'https://jvictor.gmu.edu/?p=81',
   'non-commercial research use only', false, ''),
  ('caucus-sites', 'Caucus websites', '', 'public web pages', true, 'parsed weekly'),
  ('congress-graph', 'The congress graph (a projection of this store)', '', 'derived', true,
   'rebuild runs are recorded as loads of this source')
ON CONFLICT (source_id) DO UPDATE SET
  name = EXCLUDED.name, url = EXCLUDED.url, license = EXCLUDED.license,
  commercial = EXCLUDED.commercial, notes = EXCLUDED.notes;
