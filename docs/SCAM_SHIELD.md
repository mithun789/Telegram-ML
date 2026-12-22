# Scam Shield

Scam Shield protects against scam links, fake sites, scam messages and risky accounts. Every
check runs on the phone. No message, link or contact is sent anywhere to be checked.

## What you see

- **A label on every message with a link, file or scam-like text**, next to the time, with no tap:
  `🛡 Trusted link`, `🛡 No red flags`, `⚠️ Suspicious link`, `⛔ Dangerous link`,
  `⚠️ Possible scam`, `⛔ Looks like a scam`.
- **A warning before a risky link opens**, instead of opening it. It names the site, says which
  brand it imitates, lists why it was flagged, shows what's inside (Telegram's own preview,
  a file it downloads, a short link that hides its target) and offers to block the site.
- **Inspect**: on a tap, the phone follows the link's redirects and reads the first 64 KB of the
  page, without running scripts and without cookies, then shows where it really ends, the page
  title, whether it asks for a password and whether it downloads a file. It stops before
  contacting a site that is already known to be dangerous.
- **Safety check** in a private chat's menu: a trust card for the account.
- **A short note when a private chat opens with a risky stranger.**
- **Settings > Privacy and Security > Scam Shield**: switches, the optional CAS ban list, and
  your own list of blocked sites.

## How links are judged (`LinkAnalyzer`)

Each link gets a score from weighted signs, then a verdict (60 or more is dangerous, 25 or more
is suspicious). The main signs:

- A brand's name on a site that isn't the brand's (`paypal-verify.xyz`, `telegram.org.login.top`)
- Look-alike spellings and mixed alphabets (`teIegram.org`, `rnicrosoft.com`, Cyrillic letters)
- The link text shows one site but the link goes to another
- `javascript:` and `intent:` links, `user@host` tricks, raw IP addresses
- Apps and programs (`.apk`, `.exe`), double extensions (`invoice.pdf.exe`)
- Short links, cheap domain endings, free hosting, bait words (`verify`, `airdrop`, `gift`)
- Your own blocked sites

Official sites of the listed brands get "Trusted link". Everything else with no red flags gets
"No red flags", which is not a promise that it is safe.

## How messages are judged (`ScamTextAnalyzer`)

Patterns common in scams: asking for a login code, "your account will be deleted", fake
support, crypto doubling, guaranteed profit, upfront fees, gift cards, remote-access apps,
"install this APK", moving to another app. Urgency alone doesn't flag a message.

It also reads Sri Lankan scams in Sinhala script and in Singlish: OTP and PIN requests
("otp eka ewanna"), account-block threats, lottery and prize messages, "pay the fee first",
work-from-home money offers, eZ Cash or reload payments, fake bank or phone company alerts
(BOC, Commercial Bank, Dialog and others) and fake parcel or customs messages. Ordinary
chats such as asking a friend for a reload or "send me the code for the Unity project" stay quiet.

## How people are judged (`TrustAnalyzer`)

Telegram doesn't share how many times an account was reported, so the trust card can't show
report counts. It uses what the app already has:

- Telegram's own **SCAM** and **FAKE** labels, and verified or official support status
- Whether they're a contact or mutual contact, and how many groups you share
- A rough account age from the account number
- Photo and username
- How they've behaved in messages this phone has seen (`BehaviorTracker`): dangerous and
  suspicious links, scam-like texts, app files, risky posts across several chats, and whether
  their first private message already pushed a link. Each message counts once.
- Your own private note and your trusted or risky mark
- Optionally, CAS (Combot Anti-Spam), a public list of accounts banned for spam

## What goes online, and when

| Feature | Goes online? | What is sent |
| --- | --- | --- |
| Labels, warnings, scam messages, trust card | Never | Nothing |
| Inspect | Only when you tap it | A plain request to that link's site, which sees your IP address and may notice the link was opened |
| CAS check | Only when switched on and tapped | The account's number, to api.cas.chat |

## Telegram API terms

A fork that ships needs its own `api_id`, an app name without "Telegram" unless it says
"Unofficial", and no official logo. Scam Shield keeps to the terms: no chat data leaves the
phone, nothing is used to train models, and it doesn't hide read status or keep
self-destructing content. CAS asks for an API key from Combot and a "Powered by CAS" credit
for commercial use.

## Code

- `messenger/safety/`: the checks in plain Java (`LinkAnalyzer`, `ScamTextAnalyzer`,
  `TrustAnalyzer`, `BehaviorTracker`, `LinkFinder`, `LinkInspector`, `CasChecker`) and `ScamShield` (settings, notes, cache)
- `ui/Components/ScamShieldAlerts.java`: warning, inspection and trust card screens
- `ui/ScamShieldSettingsActivity.java`: the settings page
- Hooks: `ChatMessageCell.measureTime` (label), `Browser.openUrl` and
  `AlertsCreator.showOpenUrlAlert` (warning), `ChatActivity` (menu and stranger note),
  `PrivacySettingsActivity` (settings row)

## Tests

`TMessagesProj/src/test/java/org/telegram/messenger/safety/` holds 53 JUnit tests for the
checks, including a local HTTP server for Inspect. Run them from Android Studio, or with
`./gradlew :TMessagesProj:test`.
