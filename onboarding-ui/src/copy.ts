// Every sentence the page shows. Edit wording here; nothing else needs to change.
// A `backtick` span renders as <code> (see Rich in components.tsx).

export const copy = {
  title: "Set up Titus",
  loading: "Checking your invitation…",
  retry: "Try again",

  lead: {
    invited: "Connect your Google account to start using Titus in Discord.",
    linked: "Setup is complete. Your Google account is connected.",
    unlinked: "This Discord account is no longer linked to a Google account.",
  },

  who: {
    heading: "Your invitation",
    discord: "Discord account",
    tier: "Access level",
    google: "Google account",
  },
  tiers: { reader: "Reader", operator: "Operator", admin: "Admin" } as Record<string, string>,

  connect: {
    title: "Connect your Google account",
    button: "Sign in with Google",
    done: "Connected",
    pending: "Requesting your sign-in link…",
    redirecting: "Opening Google sign-in…",
    accountNamed: (email: string) => `Sign in as ${email}. Any other address is refused.`,
    accountAny: "Sign in with the Google account you want to use. The next screen shows both accounts and asks you to confirm.",
    notesHeading: "What happens next",
    notes: [
      "After Google, you are asked for a second factor. Choose Biometrics (Touch ID, Face ID, Windows Hello or your phone's screen lock) or a security key.",
      "An authenticator app also works. If the app is on this same phone, copy the manual setup key into it instead of scanning the QR code.",
      "If the second-factor setup leaves you on a Cloudflare page, come back to this page and press the button again.",
    ],
    shares: "Google shares your name, email address and profile picture.",
    unlinked: "The link was removed, and this invitation has already been used. To link again, run `/login` in the Discord server.",
    unlink: {
      button: "Unlink this account",
      note: "Signs this Google account out of Titus and stops Titus answering your Discord account. You confirm on the next screen.",
    },
  },

  data: {
    title: "Connect Google data (optional)",
    button: "Connect Google data",
    note: "Lets Titus act in your Google account for tasks you approve. You can disconnect at any time.",
    locked: "Available after step 1.",
  },

  discord: {
    title: "Go back to Discord",
    invited: "Once your Google account is connected, return to the Discord server and mention Titus with a question.",
    linked: "Return to the Discord server and mention Titus with a question.",
    unlinked: "Titus answers again once your account is linked.",
    tickets: {
      button: "Open your tickets",
      note: "Your work with Titus is also on the web: tickets, their files and results.",
    },
  },

  expiry: {
    invited: (when: string) => `This invitation expires ${when}. Ask the admin who invited you for a new one after that.`,
    linked: (when: string) => `This page stays available until ${when}.`,
  },

  ended: {
    title: "This invitation has ended",
    why: "It expired or was withdrawn, so this page can no longer set up your account.",
    next: "To get a new one, run `/login` in the Discord server, or ask the admin who invited you.",
  },

  failure: {
    busy: "Too many sign-in links were requested, or another account change is still pending. Wait a few minutes and try again.",
    unavailable: "Titus is temporarily unavailable. Try again in a moment.",
    network: "Could not reach Titus. Check your connection and try again.",
  },
};
