"""
Defensive actions for each alert type.

Each action has a tag: Immediate (today), Short term (this week) or Long term
(this month or quarter). The advice is standard, free advice that any SOC
analyst would give.
"""

IMMEDIATE = "Immediate"
SHORT_TERM = "Short term"
LONG_TERM = "Long term"

PRIORITIES = [IMMEDIATE, SHORT_TERM, LONG_TERM]

ACTIONS = {
    "brute_force_ssh": [
        (IMMEDIATE, "Block the source IP at the firewall."),
        (IMMEDIATE, "Check if any login from this IP succeeded. If it did, treat the account as compromised."),
        (SHORT_TERM, "Install and configure fail2ban to ban repeated SSH failures automatically."),
        (SHORT_TERM, "Turn off password login and allow SSH keys only."),
        (SHORT_TERM, "Disable direct root login (PermitRootLogin no) and limit SSH to known IP ranges."),
        (LONG_TERM, "Add multi-factor authentication to remote access."),
    ],
    "password_spraying": [
        (IMMEDIATE, "Block the source IP and watch for a successful login for any of the tried accounts."),
        (IMMEDIATE, "Reset the password of any account that logged in from this IP."),
        (SHORT_TERM, "Enforce a strong password policy with a lockout after repeated failures."),
        (SHORT_TERM, "Remove or rename default account names such as admin, test and oracle."),
        (LONG_TERM, "Add multi-factor authentication for all remote logins."),
    ],
    "invalid_user_probing": [
        (IMMEDIATE, "Confirm the account names that were tried really do not exist."),
        (SHORT_TERM, "Turn off password login for accounts that are not needed from outside."),
        (LONG_TERM, "Reach SSH only through a VPN or an allow-list of addresses."),
    ],
    "possible_account_compromise": [
        (IMMEDIATE, "Treat the account as compromised and reset its password now."),
        (IMMEDIATE, "End the active sessions of that user."),
        (IMMEDIATE, "Review every command run after the login, including sudo commands."),
        (SHORT_TERM, "Look for new accounts, changed SSH keys, changed sudoers and new cron jobs."),
        (SHORT_TERM, "Check the other systems that this account can reach."),
        (LONG_TERM, "Add multi-factor authentication and send session logs to a central server."),
    ],
    "off_hours_login": [
        (IMMEDIATE, "Call the user and ask whether the login was theirs."),
        (IMMEDIATE, "If it was not the user, reset the password and end the session."),
        (SHORT_TERM, "Limit out-of-hours logins for sensitive accounts, or require a VPN."),
        (LONG_TERM, "Watch for unusual login times automatically, as this tool does."),
    ],
    "privilege_change": [
        (IMMEDIATE, "Confirm the change was approved by the owner of the system."),
        (IMMEDIATE, "If it was not approved, remove the new account or group membership at once."),
        (SHORT_TERM, "Review /etc/sudoers and the local admin groups every week."),
        (SHORT_TERM, "Apply least privilege: give each person only the rights the job needs."),
        (LONG_TERM, "Log every privilege change to a central server and link it to a change ticket."),
    ],
    "web_scanning": [
        (IMMEDIATE, "Rate limit or block the source IP at the web server or web application firewall."),
        (SHORT_TERM, "Remove exposed admin, backup and config paths from the web root."),
        (SHORT_TERM, "Search the server for files that should not be public, such as .env, .git and backups."),
        (LONG_TERM, "Put the site behind a web application firewall and watch 404 spikes."),
    ],
    "suspicious_user_agent": [
        (IMMEDIATE, "Block the source IP and check which pages the scanner reached."),
        (SHORT_TERM, "Block the user agents of known scanning tools at the web server."),
        (LONG_TERM, "Add bot filtering and rate limiting at the edge."),
    ],
    "web_login_bruteforce": [
        (IMMEDIATE, "Block the source IP and lock the targeted accounts for a short time."),
        (IMMEDIATE, "If a login succeeded, treat the account as compromised and reset the password."),
        (SHORT_TERM, "Add rate limiting, a CAPTCHA and account lockout to the login page."),
        (LONG_TERM, "Add multi-factor authentication to the web login."),
    ],
    "web_attack_pattern": [
        (IMMEDIATE, "Block the source IP and check whether any of the requests worked."),
        (SHORT_TERM, "Validate and sanitize all input on the server side, never in the browser only."),
        (SHORT_TERM, "Use parameterized queries instead of building SQL strings."),
        (SHORT_TERM, "Keep the web framework and its plugins patched."),
        (LONG_TERM, "Add a web application firewall and a code review checklist for input handling."),
    ],
    "server_error_spike": [
        (IMMEDIATE, "Read the web server and application error logs to find the cause."),
        (SHORT_TERM, "Fix the input that breaks the page and add input validation."),
        (LONG_TERM, "Add error-rate monitoring so a spike alerts you by itself."),
    ],
    "brute_force_windows": [
        (IMMEDIATE, "Block the source IP and check whether the account logged on."),
        (IMMEDIATE, "If a logon succeeded, reset the account password at once."),
        (SHORT_TERM, "Turn on the account lockout policy and strong password rules."),
        (SHORT_TERM, "Disable or rename the built-in Administrator account."),
        (LONG_TERM, "Add multi-factor authentication for remote desktop and network logons."),
    ],
    "audit_log_cleared": [
        (IMMEDIATE, "Treat this as a high priority incident and preserve all remaining evidence."),
        (IMMEDIATE, "Find out who had the right to clear the log and ask them why."),
        (SHORT_TERM, "Send logs to a separate central server so local erasing does not remove them."),
        (SHORT_TERM, "Review the changes made on the machine around that time."),
        (LONG_TERM, "Restrict the right to manage the security log to a small group of people."),
    ],
}

DEFAULT_ACTIONS = [
    (IMMEDIATE, "Review this alert by hand and decide what to do next."),
]


def get_actions(event_type):
    """Return the action list for one event type. Unknown types get a safe default."""
    return ACTIONS.get(event_type, DEFAULT_ACTIONS)
