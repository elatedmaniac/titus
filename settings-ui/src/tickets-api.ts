// The tickets page's view of /api/tickets and /api/inbox (discord-bot/app/tickets_api.py): reads,
// and the writes a person makes on the page (answers, feedback, comments, close and reopen).
import { call } from "./api";
import type { Activity, FileEntry, Feedback, Question, TicketEvent, UnreadComment } from "./ticket-format";

export interface Counts { questions: number; feedback: number; comments?: number; files: number; turns: number }
export interface TicketRow { id: string; status: string | null; summary: string; opened?: string; requester?: string; close_proposed_at?: string; goal_state?: string | null; goal_status?: string | null; goal_note?: string; blockers?: number; counts?: Counts; last_turn?: string | null; snippet?: string; matched?: string }
export interface TicketList { tickets: TicketRow[]; total: number; query?: string }
export interface TicketRecord { questions: Question[]; feedback: Feedback[]; unread_comments?: UnreadComment[]; files: FileEntry[]; turns: number; last_turn: { rid: string; at: string } | null }
export interface Ticket { id: string; status: string; summary: string; opened: string; requester: string; category: string; exit_criteria: string; success_definition?: string; constraints: string[]; close_proposed_at: string; close_proposed_by: string; goal_state: string | null; goal_status?: string | null; goal_note?: string; blockers: string[]; context: string; commits: string[]; record: TicketRecord }
export interface Milestone { description: string; kind: string; status: string; note: string }
export interface Goal { state: string; unattended: boolean; criteria: Milestone[] }
export interface TicketDetail { ticket: Ticket; goal: Goal | null; activity?: Activity }
export interface EventPage { ticket: string; events: TicketEvent[]; next: number | null }
export interface ToolCall { seq: number; name: string; args: string; outcome: string; ms: number }
export interface Verdict { claim: string; verdict: string; sentence: string; because?: string }
export interface StoredTurn { rid: string; ticket: string; at: string; body: { question?: string; answer?: string; asked_by?: string; surface?: string; stop?: string | null; tokens_in?: number; tokens_out?: number; trace?: { tools?: ToolCall[]; verdicts?: Verdict[] } | null } }
export interface PendingRecord { id: string; tool?: string; title?: string; detail?: string; origin?: string }
export interface Inbox { email: string; questions: Question[]; approvals: PendingRecord[]; goals?: Array<{ id: string; summary: string; goal_state: string; goal_status?: string | null; goal_note?: string; waiting?: boolean }>; proposals: Array<{ id: string; summary: string; close_proposed_at: string; close_proposed_by: string }>; blocked: Array<{ id: string; summary: string; blockers: string[] }> }

export interface UploadOpened { upload: string; url: string; chunk: number; size: number; name: string }
export interface TriageMember { path: string; size: number; dir: boolean }
export interface TriageResult {
  size?: number; type?: string; seconds?: number; errors?: Record<string, string>;
  entropy?: { mean: number; high_share: number; windows: Array<{ offset: number; entropy: number }> };
  strings?: { classes: Record<string, { count: number; shown: Array<{ at: string; value: string }> }>; scanned_bytes: number; complete: boolean };
  contents?: { readable: boolean; why?: string; members?: number; files?: number; bytes_inside?: number; shown?: TriageMember[]; not_shown?: number; largest?: TriageMember[] };
}
export interface FileDetail { file: import("./ticket-format").FileEntry; triage: { state: string; result?: TriageResult; why?: string }; analysis?: { state: string; error?: string; seconds?: number; why?: string } }
export interface Usage { owner_bytes: number; owner_limit: number; file_limit: number }

export type AnswerBody = { question: string; note?: string } & ({ value: string | number | boolean } | { other: string });
export interface FeedbackTarget { rid?: string; claim?: number; milestone?: string; seq?: number }
export interface FeedbackBody { target: FeedbackTarget; category: string; text?: string }
export interface CommentBody { target?: FeedbackTarget; text: string }

const ref = (r: string) => encodeURIComponent(r);

export const tickets = {
  list: (status: string, q: string, limit: number, offset: number) => {
    const params = new URLSearchParams({ status, limit: String(limit), offset: String(offset) });
    if (q) params.set("q", q);
    return call<TicketList>("GET", `/api/tickets?${params.toString()}`);
  },
  get: (r: string) => call<TicketDetail>("GET", `/api/tickets/${ref(r)}`),
  newer: (r: string, after: number) => call<EventPage>("GET", `/api/tickets/${ref(r)}/events?after=${after}&limit=200`),
  older: (r: string, before: number) => call<EventPage>("GET", `/api/tickets/${ref(r)}/events?before=${before}&limit=40`),
  turn: (r: string, rid: string) => call<StoredTurn>("GET", `/api/tickets/${ref(r)}/turns/${encodeURIComponent(rid)}`),
  inbox: () => call<Inbox>("GET", "/api/inbox"),
  answer: (r: string, body: AnswerBody) => call<{ answer: { question: string; value: unknown }; resumed: boolean }>("POST", `/api/tickets/${ref(r)}/answers`, body),
  openUpload: (r: string, name: string, size: number, declared: string) => call<UploadOpened>("POST", `/api/tickets/${ref(r)}/uploads`, { name, size, ...(declared ? { declared } : {}) }),
  registerFile: (r: string, upload: string) => call<{ file: { sha256: string }; triage: string }>("POST", `/api/tickets/${ref(r)}/files`, { upload }),
  file: (r: string, sha: string) => call<FileDetail>("GET", `/api/tickets/${ref(r)}/files/${encodeURIComponent(sha)}`),
  // The POST starts triage and records finished work; the GET only reads (no cross-site effect).
  triage: (r: string, sha: string) => call<FileDetail>("POST", `/api/tickets/${ref(r)}/files/${encodeURIComponent(sha)}/triage`, {}),
  usage: () => call<Usage>("GET", "/api/uploads/usage"),
  extract: (r: string, sha: string, member: string) => call<{ file: { sha256: string; name: string } }>("POST", `/api/tickets/${ref(r)}/files/${encodeURIComponent(sha)}/members`, { member }),
  analyze: (r: string, sha: string) => call<{ analysis: { state: string } }>("POST", `/api/tickets/${ref(r)}/files/${encodeURIComponent(sha)}/analysis`, {}),
  feedback: (r: string, body: FeedbackBody) => call<{ feedback: { id: string }; resumed?: boolean }>("POST", `/api/tickets/${ref(r)}/feedback`, body),
  comment: (r: string, body: CommentBody) => call<{ comment: { id: string }; resumed?: boolean }>("POST", `/api/tickets/${ref(r)}/comments`, body),
  approvePlan: (r: string) => call<{ unattended: boolean; thread: string | null }>("POST", `/api/tickets/${ref(r)}/goal/approve`, {}),
  close: (r: string, reason: string) => call<{ ticket: TicketRow }>("POST", `/api/tickets/${ref(r)}/close`, reason ? { reason } : {}),
  reopen: (r: string, reason: string) => call<{ ticket: TicketRow }>("POST", `/api/tickets/${ref(r)}/reopen`, { reason }),
};
