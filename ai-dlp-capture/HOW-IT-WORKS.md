# How the AI DLP extension works — a plain-language guide

> **This guide describes the first, watch-only version of the extension.** The
> current extension does block, redact and hold prompts and files: it scans
> them on the PC through the local host (`aidlp-sanitizer`), never sends prompt
> text to the server, and holds a prompt when its scan cannot finish. For how
> it behaves today, read `README.md` in this folder. The sections below are
> kept as a plain-language introduction to how the page script, the service
> worker and the site adapters divide the work; statements such as "it does
> not stop anything" and the 10 MB file limit no longer apply.

This explains **every piece of code** in `adapters.js`, `content.js` and
`background.js` without assuming you write software.

---

## 1. The one-sentence version

When someone types, pastes, or attaches a file to an AI chatbot, this extension
**notices, keeps a copy of what's in the message box, and sends it to a checking
service** — the text when they hit send, the file the moment it's picked.

This first version did not stop, change, or warn about anything; it only
watched and reported. The current extension does all three (see `README.md`).

---

## 2. The cast: three files

Think of a company mailroom.

| File | Role | Analogy |
| --- | --- | --- |
| `adapters.js` | Knows where the message box and send button live on each website | **The floor plan** — one page per building |
| `content.js` | Lives inside the web page. Watches what you type, paste, attach and click | **The observer** in the room |
| `background.js` | Lives outside the page. Talks to the checking service | **The courier** who takes it to the lab |

They can't do each other's jobs: the observer isn't allowed to make outside
network calls, and the courier can't see the page. So they pass notes.

In this first version **the courier never brought anything back**, so the note
was one-way. Today the courier does bring the local host's verdict back, and
the observer holds, cleans or warns about the message accordingly.

---

## 3. Three ideas that explain almost everything

**a) Standing at the door.** When you press a key, the browser offers the event
to everyone watching, outermost first. The observer stands at the outermost
position so it sees everything — but unlike a security guard, **it never stops
anyone**. It watches and lets go.

**b) The buffer is a mirror.** The "buffer" is just a copy of what's currently in
the message box, refreshed on every keystroke and after every paste. Because it's
re-read from the box rather than assembled from keystrokes, it can't drift out of
step with what you actually see — including edits you make after pasting.

**c) Text waits for send; files don't.** Text is only reported when you hit
send. A file is reported the moment we've read it, because a file is already
leaving your machine at that point and waiting for send would be too late.

---

## 4. `adapters.js` — the floor plan

One entry per website, each listing: the site's `id` and display name, which
web addresses it covers, an ordered list of ways to find the message box, an
ordered list of ways to find the send button, and how to recognise that button
when it has turned into "Stop".

**`resolve(location)`** picks the entry matching the current website, or returns
nothing — and nothing means the extension does absolutely nothing on that page.

**Why the lists are ordered.** They're tried top to bottom, first hit wins. A
page can have several editable boxes (ChatGPT's Canvas, a rename field, a search
box), so the most specific description must come first. If you just asked the
browser for "any editable box" it would hand back whichever appears first in the
page, which may be the wrong one.

**`hostMatches`** deliberately checks for an exact site or a proper subdomain,
never "contains". Otherwise a lookalike address could pick up a real site's floor
plan.

---

## 5. `content.js` — the observer

### 5.1 Getting started

At the very top: a `DEBUG` switch that **ships turned off**. On, it prints prompt
text to the developer console and draws a small counter box. Both are testing
aids; this piece of work forbids showing anything to real users.

Then it looks up the floor plan for the current site. **No floor plan → it stops
immediately** and does nothing at all.

### 5.2 Working with modern web pages

Some sites build their message box inside a sealed compartment (a "shadow root").
Ordinary ways of looking around the page can't see inside one, and the browser
even disguises where events came from. These four helpers handle that, so the
same code works on ordinary and sealed pages alike:

| Function | Plain meaning |
| --- | --- |
| `eventTarget(e)` | "Which element did this *really* come from?" — the browser reports the sealed container instead of the thing inside it |
| `closestDeep(node, sel)` | "Walk outwards until you find X" — and step out of sealed compartments on the way |
| `deepQuery(sel)` | "Find X anywhere on the page" — including inside sealed compartments |
| `deepQueryFirstOf(list)` | Tries each description in order and returns the first thing found |

One honest limit: a compartment can be sealed *shut*, in which case nothing can
look inside. Events still escape it, so typing, pasting and sending are still
noticed — only *searching* fails.

### 5.3 Finding and reading the message box

| Function | What it does |
| --- | --- |
| `resolveComposer(target)` | "Is this thing inside the message box?" Walks outwards, trying each description in order |
| `findComposer()` | "Where is the message box?" Prefers the one you last typed in, then searches |
| `readText(el)` | Reads the box's contents. Handles both kinds of box the web uses |
| `syncBuffer(el)` | Refreshes the mirror copy from the box |
| `currentText(el)` | What we're about to report: the live box, falling back to the mirror if the box has already been torn down |

### 5.4 The watchers

Eight posts at the door, each noticing one kind of event: typing, pasting, key
presses, clicks, form sends, file choosing, file dropping, and — via
**`onFocusIn`** — clicking into the box, which simply remembers which box you're
using so a later send knows where to read from. None of them interferes.

### 5.5 Typing and pasting

**`onInput`** — every keystroke: refresh the mirror. **It does not report
anything.** Typing on its own must never reach the checking service.

**`onPaste`** — on paste: if a screenshot or file was pasted, that's an upload
and gets reported. Pasted *text* is only copied into the mirror.

There's a subtlety worth knowing: at the instant of pasting, the pasted text
isn't in the box yet. So this waits a beat and then reads the box, which is what
makes "captured at the moment of paste" genuinely true rather than relying on a
later event happening.

**`gatherClipboardFiles`** — a pasted screenshot can arrive in either of two
compartments depending on the browser; this checks both.

### 5.6 Noticing a send

**`onKeyDown`** — is this Enter? Not Shift+Enter (that's a new line), and not an
Enter confirming a Chinese/Japanese/Korean character.

**`onSendClick`** — did the click land on the send button? **`findSendButtonInPath`**
checks the chain of elements under the cursor. **`isStopButton`** makes sure we
don't treat "Stop generating" as a send.

**`onFormSubmit`** — some sites send via a form rather than a button.

**`handleSubmit`** — the one place text is reported. It first ignores repeats
within 400 milliseconds, because a single send often shows up as an Enter *and* a
click *and* a form send; without this the service would receive the same prompt
three times. Then it reports the current contents, and blanks the mirror so a
second Enter can't re-report text that's no longer there.

### 5.7 Noticing an upload

**`onFileChange`** (the "+" button) and **`onDrop`** (drag and drop) simply
notice files and pass them on — no interference.

**`fileKey`** builds a fingerprint from a file's name, size and date.
**`collectFiles`** uses it to make sure one user action doesn't report the same
file twice, since a single action can fire several events.

**`processFile`** — reads the file and reports it. In this first version files
over 10 MB weren't read and only their details went across; today files go to
the local host up to its cap (500 MB by default). **`readAsBase64`** turns a file's contents into plain text, because plain
text is the only thing that can travel between the observer and the courier.

### 5.8 The one-way note

**`forwardToPiiService`** — the **single doorway** to the outside. Nothing else
in the observer's code may reach the network.

It's deliberately built so **no answer can come back**: it sends the note without
leaving a return address. That's not an oversight — handling the answer is a
separate piece of work, and building it this way makes it impossible to do by
accident.

### 5.9 The self-check

Chat websites are built a moment *after* the page starts loading, so looking for
the message box immediately always fails. These functions handle that:

| Function | What it does |
| --- | --- |
| `probe()` | Looks for the message box and send button. Reports `OK`, `DEGRADED` (box but no button), or `FAILED` |
| `setProbeStatus()` | Records the result and, once retries are exhausted, prints a clear console warning |
| `scheduleProbe()` | Retries at 0.4s, 1.2s, 3s, 6s, 12s — patient enough not to cry wolf while the site is still loading |

Plus a check every 3 seconds for the page address changing: these sites switch
conversations without reloading, which can rebuild the message box, so the
self-check starts again. A console warning is the *only* alarm available, since
user-facing messages are out of scope — **so read the console before believing a
site is covered.**

### 5.10 The counter box

**`ensureBadge`** / **`updateBadge`** — the small box showing keystrokes, pastes,
sends, uploads and self-check status. Only appears when `DEBUG` is on, which it
isn't by default.

---

## 6. `background.js` — the courier

**The message listener** — the inbox. Picks the right errand. Notably it does
*not* hold the line open for a reply, which is what makes the one-way design
real.

**`sendText(payload)`** — sends the prompt to the checking service and logs
whether it arrived. **It deliberately doesn't look at the answer.**

**`sendFile(payload)`** — the same for a file: turns the plain-text version back
into real file content and uploads it. If the file was too big to read, it says
so and stops. Also logs only whether it arrived.

---

## 7. Three walkthroughs

**You type "hello" and press Enter.** Each letter refreshes the mirror; nothing
is sent. On Enter, the current contents go to the checking service once. Your
message sends completely normally — the extension neither delays nor alters it.

**You paste a paragraph, edit a word, then press Enter.** The paste refreshes the
mirror (nothing sent). The edit refreshes it again. On Enter, what's reported is
the *edited* text — what's actually on screen.

**You attach a file.** It's noticed, read, and reported straight away, without
waiting for you to press send. The file also uploads to the chatbot as normal,
because nothing is being blocked.

---

## 8. What this cannot do

- **It knows four tools by heart: ChatGPT, Claude, Gemini and Grok.** Each was
  checked on the real site. Any other tool (Microsoft Copilot, DeepSeek, …) is
  covered only if the admin adds it to the policy's site list, and then with
  generic floor plans. The self-check is how you find out whether they fit; the
  console warning is the only signal.
- **Files chosen through newer browser APIs or cloud pickers** (Google Drive,
  OneDrive) are invisible to it — in the cloud-picker case the file never passes
  through the browser at all.
- **Files over the local host's cap** (500 MB by default) are not scanned; they
  are handled as unscannable files (see `README.md`).
- **Sealed-shut compartments** can't be searched, so the self-check may say
  `DEGRADED` even while typing and sending are still noticed correctly.
- **It only covers web browsers.** Desktop apps, phone apps, and coding
  assistants are different channels entirely.
- **This first version did not protect anything.** It watched and reported. The
  current extension stops, warns and cleans up (see `README.md`).

---

## 9. One thing to remember when testing

The browser keeps running the **old** copy of this code in any tab that was
already open. After changing anything: reload the extension on the extensions
page, **then** refresh the tab.
