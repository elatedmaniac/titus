"""Evidence contracts for QuiverQuant rows (quiver_data, quiver_top, quiver_exposure).

One contract per dataset family. Each admits one row and projects the one fact that
row states; the field names are the ones the OpenAPI schema gives each response
(sources/quiverquant.endpoints.json). A row that lacks a field projects nothing for it.
`ROW_CONTRACTS` maps a dataset name to its adapter; a dataset with no entry records no
facts (Polymarket trades and corporate jet flights have no claim vocabulary yet).

`aliases` gives the other names a row carries for the entities it names: a member's
surname and title ("Pelosi", "Rep. Pelosi") and, from a lobbying line, the client's
company name for its ticker. Each is one `alias` fact under its own contract, so a claim
written the way an answer writes a name is met by the fact filed under the disclosure's.
"""

from collections.abc import Callable
import hashlib
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, create_model

from .kinds import _norm
from .evidence import Contract, Projection, observed


class RowRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str = Field(pattern=r"^quiver:[a-z_]+:\d+$")  # dataset and row position
    payload: dict


class AliasRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str = Field(pattern=r"^quiver:[a-z_]+:\d+:a\d+$")  # row, then alias position
    id: str
    alias: str


class AliasResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    subject: str
    complete: bool
    id: str
    alias: str


@observed(
    Contract(
        "quiver.alias",
        "1",
        "quiverquant",
        AliasRequest,
        AliasResult,
        "subject",
        "subject",
        "complete",
        (Projection("alias", ("id", "alias")),),
    )
)
def alias_observation(request: AliasRequest) -> AliasResult:
    return AliasResult(subject=request.subject, complete=True, id=request.id, alias=request.alias)


_SUFFIX = frozenset({"jr", "jr.", "sr", "sr.", "ii", "iii", "iv"})
_TITLES = {"Representatives": ("Rep.", "Representative"), "Senate": ("Sen.", "Senator")}
_CHAMBER = {
    "congress_trading": "House",
    "senate_trading": "Senate",
    "house_trading": "Representatives",
}


def _member_aliases(full: str, chamber: str | None) -> list[str]:
    """How an answer may shorten a member's name: the surname alone, and with the chamber's
    title in its short and long forms. An unknown chamber gets both titles."""
    parts = [t for t in full.split() if t.lower() not in _SUFFIX]
    if len(parts) < 2:
        return []
    surname = parts[-1]
    titles = [_TITLES[c] for c in _TITLES if chamber and c.lower().startswith(chamber.lower()[:3])]
    titles = titles or list(_TITLES.values())
    out = [surname]
    for short, long in titles:
        out += [
            f"{short} {surname}",
            f"{short[:-1]} {surname}",
            f"{long} {surname}",
            f"{long} {full}",
        ]
    return out


def lobbying_companies(rows: list[dict]) -> set[str]:
    """The lead word of the company a ticker's lobbying lines are about. QuiverQuant matches
    clients to a ticker loosely ("FORS MARSH GROUP" and "SMARSH INC." come back for MRSH), so
    a client is taken as a name for the ticker only when it opens with the same word as the
    company that lobbies in house (client and registrant one and the same), or, with no such
    line, as the commonest client."""
    from collections import Counter

    def lead(name: str | None) -> str | None:
        words = _norm(name).split() if name else []
        return words[0] if words else None

    own = Counter(
        lead(_text(r.get("Client")))
        for r in rows
        if _text(r.get("Client"))
        and _text(r.get("Registrant"))
        and _norm(r["Client"]) == _norm(r["Registrant"])
    )
    pool = own or Counter(lead(_text(r.get("Client"))) for r in rows if _text(r.get("Client")))
    pool.pop(None, None)
    top = pool.most_common(1)[0][0] if pool else None
    return {top} if top is not None else set()


def aliases(dataset: str, r: dict, companies: set[str] | None = None) -> list[tuple[str, str]]:
    """(entity, alias) pairs a row carries, beyond the fact it states. `companies` is
    `lobbying_companies` of the rows the lobbying row came with."""
    out: list[tuple[str, str]] = []
    member = _text(r.get("Representative") or r.get("Senator") or r.get("Name"))
    if member and dataset in ROW_CONTRACTS:
        chamber = _text(r.get("House") or r.get("Chamber")) or _CHAMBER.get(dataset)
        if chamber == "House":
            chamber = "Representatives"
        out += [(member, a) for a in _member_aliases(member, chamber)]
    if dataset == "trump_trades":
        out += [("Donald Trump", a) for a in ("Trump", "President Trump", "Donald J. Trump")]
    if dataset in ("legislation", "bill_summaries") and (bill := bill_id(r)):
        shown = bill_number(bill)
        out += [(bill, a) for a in (shown, shown.replace(" ", ""), shown.replace(".", ""))]
    ticker = _text(r.get("Ticker"))
    if ticker:
        out.append((ticker, f"${ticker}"))
        if dataset == "lobbying" and (client := _text(r.get("Client"))):
            words = _norm(client).split()
            if companies is None or (words and words[0] in companies):
                out.append((ticker, client))
    return out


def _text(v: Any) -> str | None:
    if v is None or isinstance(v, bool):
        return None
    s = str(v).strip()
    return s or None


def _day(v: Any) -> str | None:
    s = _text(v)
    return s[:10] if s else None


def _value(v: Any) -> Any:
    """A number as it came (QuiverQuant sends some as "80000.0"); the kind reads it."""
    return v if isinstance(v, int | float) and not isinstance(v, bool) else _text(v)


def _row_contract(
    name: str, predicate: str, args: tuple[str, ...], read: Callable[[dict], dict[str, Any]]
):
    """A one-fact contract: `read` maps a row to the projection's arguments."""
    result = create_model(
        f"{name.title().replace('_', '').replace('.', '')}Result",
        __config__=ConfigDict(strict=True, extra="forbid"),
        subject=(str, ...),
        complete=(bool, ...),
        **dict.fromkeys(args, (Any, None)),
    )

    def adapter(request: RowRequest):
        return result(subject=request.subject, complete=True, **read(request.payload))

    adapter.__name__ = f"{predicate}_observation"
    return observed(
        Contract(
            name,
            "1",
            "quiverquant",
            RowRequest,
            result,
            "subject",
            "subject",
            "complete",
            (Projection(predicate, args),),
        )
    )(adapter)


# dataset -> the fields that identify one real-world record. A trade disclosed twice (a
# periodic transaction report and its amendment) comes back as two rows; a count or sum
# over them is wrong by the repeat, so rows are collapsed to one per key before they are
# recorded or totalled, and an `identity` fact says so (reasoning._identity; tools._distinct_rows). Lobbying rows
# have no filing id here (lda.gov's do): only exact repeats are collapsed, with no identity.
ROW_KEYS: dict[str, tuple[str, ...]] = {
    "congress_trading": (
        "Representative",
        "Ticker",
        "Transaction",
        "TransactionDate",
        "Range",
        "Amount",
    ),
    "senate_trading": ("Senator", "Ticker", "Transaction", "Date", "Range", "Amount"),
    "house_trading": ("Representative", "Ticker", "Transaction", "Date", "Range", "Amount"),
    "gov_contract_awards": ("Ticker", "action_date", "Date", "Amount", "Agency", "Description"),
    # A lobbying line repeated with its issues in another order is the same line (JPM,
    # 2026-11-14: two S-3 Group lines twice each, $100,000 counted twice). Only exact
    # repeats go: with no filing id, two real lines can still look alike, so lobbying gets
    # no identity fact and its sums stay bounds (UNIDENTIFIED).
    "lobbying": ("Client", "Registrant", "Amount", "Date", "Issue", "Specific_Issue"),
}
# Fields whose parts ("Banking \n Budget/Appropriations") are a set, not a sequence.
UNORDERED = frozenset({"Issue", "Specific_Issue"})
# Collapsed for exact repeats, but with no record id: no identity fact.
UNIDENTIFIED = frozenset({"lobbying"})


def key_part(field: str, value: Any) -> str:
    text = str(value or "").strip().lower()
    if field in UNORDERED:
        return "\n".join(sorted(p.strip() for p in text.split("\n") if p.strip()))
    return text


def row_key(fields: tuple[str, ...], row: dict) -> tuple[str, ...]:
    return tuple(key_part(f, row.get(f)) for f in fields)


# Every field any trading dataset keys on, plus the Trump table's own dates: a trade fact's
# record argument is the key over the ones its row has, so two rows the tool counts as two
# trades are two facts, however their member, side, date and band read (2026-11-14: JPM,
# David Perdue's "Sale (Partial)" and "Sale (Full)" on one day were one "sell" fact).
_TRADE_FIELDS = tuple(
    dict.fromkeys(
        f for d in ("congress_trading", "senate_trading", "house_trading") for f in ROW_KEYS[d]
    )
) + ("Traded", "Filed")


def _record(r: dict) -> str:
    fields = tuple(f for f in _TRADE_FIELDS if f in r)
    return hashlib.sha256("\x1f".join(row_key(fields, r)).encode()).hexdigest()[:12]


def _trade(r: dict) -> dict[str, Any]:
    return {
        "member": _text(r.get("Representative") or r.get("Senator") or r.get("Name")),
        "ticker": _text(r.get("Ticker")),
        "side": _text(r.get("Transaction")),
        "date": _day(r.get("TransactionDate") or r.get("Date")),
        "range": _range(r),
        "record": _record(r),
    }


def _range(r: dict) -> str | None:
    """The disclosed amount band ("$1,001 - $15,000"): part of what makes a trade one
    record, so two same-day trades by one member in different bands stay two facts, as
    ROW_KEYS counts them. Trump's rows carry the band as Amount; a row with no
    band records "unstated" (a fact with a missing value is dropped)."""
    band = _text(r.get("Range"))
    if band is None and isinstance(r.get("Amount"), str) and "$" in r["Amount"]:
        band = _text(r["Amount"])
    return band or "unstated"


def _quarter(r: dict) -> str | None:
    try:
        return f"{int(r['Year']):04d}-{(int(r['Qtr']) - 1) * 3 + 1:02d}-01"
    except (KeyError, TypeError, ValueError):
        return None


def _lobbyist(r: dict) -> str | None:
    full = " ".join(
        x for x in (_text(r.get("LobbyistFirstName")), _text(r.get("LobbyistLastName"))) if x
    )
    return full or None


trade = _row_contract(
    "quiver.trade", "stock_trade", ("member", "ticker", "side", "date", "range", "record"), _trade
)
lobbying = _row_contract(
    "quiver.lobbying",
    "lobbying_spend",
    ("client", "registrant", "amount", "date"),
    lambda r: {
        "client": _text(r.get("Client")),
        "registrant": _text(r.get("Registrant")),
        "amount": _value(r.get("Amount")),
        "date": _day(r.get("Date")),
    },
)
contract_quarter = _row_contract(
    "quiver.contract_quarter",
    "contract_quarter",
    ("ticker", "date", "amount"),
    lambda r: {
        "ticker": _text(r.get("Ticker")),
        "date": _quarter(r),
        "amount": _value(r.get("Amount")),
    },
)
contract_action = _row_contract(
    "quiver.contract_action",
    "contract_action",
    ("ticker", "agency", "obligation", "date"),
    lambda r: {
        "ticker": _text(r.get("Ticker")),
        "agency": _text(r.get("Agency")),
        "obligation": _value(r.get("Amount")),
        "date": _day(r.get("action_date") or r.get("Date")),
    },
)
dark_pool = _row_contract(
    "quiver.off_exchange",
    "dark_pool",
    ("ticker", "date", "dpi"),
    lambda r: {
        "ticker": _text(r.get("Ticker")),
        "date": _day(r.get("Date")),
        "dpi": _value(r.get("DPI")),
    },
)
close_price = _row_contract(
    "quiver.daily_price",
    "close_price",
    ("ticker", "date", "price"),
    lambda r: {
        "ticker": _text(r.get("Ticker")),
        "date": _day(r.get("Date")),
        "price": _value(r.get("Close")),
    },
)
pac_donation = _row_contract(
    "quiver.pac_donation",
    "pac_donation",
    ("ticker", "candidate", "amount", "date"),
    lambda r: {
        "ticker": _text(r.get("Ticker")),
        "candidate": _text(r.get("CandidateName")),
        "amount": _value(r.get("TransactionAmount")),
        "date": _day(r.get("TransactionDate")),
    },
)
revolving_lobbyist = _row_contract(
    "quiver.revolving_door",
    "revolving_lobbyist",
    ("lobbyist", "employer", "client"),
    lambda r: {
        "lobbyist": _lobbyist(r),
        "employer": _text(r.get("FormerEmployer")),
        "client": _text(r.get("Client")),
    },
)
member_holding = _row_contract(
    "quiver.holding",
    "member_holding",
    ("member", "ticker", "amount"),
    lambda r: {
        "member": _text(r.get("Name")),
        "ticker": _text(r.get("Ticker")),
        "amount": _value(r.get("CurrentHolding")),
    },
)
_BILL_ID = re.compile(r"^\s*([A-Za-z.\s]+?)\.?\s*(\d{1,5})\s*$")


def bill_id(r: dict) -> str | None:
    """The bill a legislation or bill-summary row is about, as congress_votes names it
    (`bill:hr1-119`): from `billID` ("S.3577", "H.R.1") or `billType` + `number`."""
    congress = _text(r.get("congress"))
    if not congress or not congress.isdigit():
        return None
    kind, number = None, None
    if (raw := _text(r.get("billID"))) and (m := _BILL_ID.match(raw)):
        kind, number = re.sub(r"[^a-z]", "", m.group(1).lower()), m.group(2)
    elif (bt := _text(r.get("billType"))) and (n := _text(r.get("number"))) and n.isdigit():
        kind, number = bt.lower(), n
    if number is None:
        return None
    if kind in ("hr", "s", "hres", "sres", "hjres", "sjres", "hconres", "sconres"):
        return f"bill:{kind}{int(number)}-{congress}"
    return None


def bill_number(bill: str) -> str:
    """`bill:hr1-119` as prose writes it: "H.R. 1", "S. 3577", "S.J.Res. 7"."""
    kind, _, rest = bill.removeprefix("bill:").partition("-")
    m = re.match(r"([a-z]+?)(\d+)$", kind)
    if not m:
        return bill
    shown = {
        "hr": "H.R.",
        "s": "S.",
        "hres": "H.Res.",
        "sres": "S.Res.",
        "hjres": "H.J.Res.",
        "sjres": "S.J.Res.",
        "hconres": "H.Con.Res.",
        "sconres": "S.Con.Res.",
    }.get(m.group(1), m.group(1).upper())
    return f"{shown} {m.group(2)}"


bill_title = _row_contract(
    "quiver.bill",
    "name",
    ("id", "name"),
    lambda r: {"id": bill_id(r), "name": _text(r.get("title") or r.get("bill"))},
)
trump_trade = _row_contract(
    "quiver.trump_trade",
    "stock_trade",
    ("member", "ticker", "side", "date", "range", "record"),
    lambda r: {
        "member": "Donald Trump",
        "ticker": _text(r.get("Ticker")),
        "side": _text(r.get("Transaction")),
        "date": _day(r.get("Traded") or r.get("Date")),
        "range": _range(r),
        "record": _record(r),
    },
)
member_trade_count = _row_contract(
    "quiver.politician",
    "member_trade_count",
    ("member", "count"),
    lambda r: {"member": _text(r.get("Name")), "count": _value(r.get("TradeCount"))},
)
quiver_total = _row_contract(
    "quiver.total",
    "quiver_total",
    ("dataset", "group", "metric", "value", "since", "until"),
    lambda r: {
        k: _value(r.get(k)) if k == "value" else _text(r.get(k))
        for k in ("dataset", "group", "metric", "value", "since", "until")
    },
)

ROW_CONTRACTS = {
    "congress_trading": trade,
    "senate_trading": trade,
    "house_trading": trade,
    "lobbying": lobbying,
    "gov_contracts": contract_quarter,
    "gov_contract_awards": contract_action,
    "off_exchange": dark_pool,
    "daily_prices": close_price,
    "corporate_donors": pac_donation,
    "revolving_door": revolving_lobbyist,
    "congress_stock_holdings": member_holding,
    "congress_politicians": member_trade_count,
    "legislation": bill_title,
    "bill_summaries": bill_title,
    "trump_trades": trump_trade,
}
