# AI Network Analyzer — User Guide

A friendly walkthrough of the dashboard for anyone opening it for the first time.
No technical background needed — this guide explains what each part does and how to use it.

---

## What is this tool?

The AI Network Analyzer takes a network capture (a recording of the traffic on
your network) and turns it into something you can actually read and understand.

Instead of scrolling through thousands of raw packets, you get:

- A clear **overview** of what happened on the network
- **Charts and summaries** of which devices and protocols were active
- Automatic **warnings** about anything unusual or risky
- A built-in **AI assistant** that answers questions in plain English

Think of it as a translator that turns raw network data into a story you can follow.

---

## Getting started

1. Open the dashboard in your web browser.
2. Load some data to analyze (see the next section).
3. Once data is loaded, the dashboard fills in automatically — no setup required.

At the very top you'll always see a few quick facts about what you're looking at:
the **file name**, the **number of packets**, the **device or switch** the data
came from, and a **warning count** if anything unusual was found. Clicking the
warning count jumps you straight to the details.

---

## Loading your data

There are three ways to get data into the dashboard. Look for the buttons near
the top of the screen.

| Option | What it does |
|--------|--------------|
| **⬆ Upload PCAP** | Load a saved network capture file from your computer. This is the most common way to start. |
| **⚡ Trap CSV** | Load a spreadsheet of alerts/notifications collected from your network devices. |
| **New Capture** | Start fresh — takes you to the setup screen to capture live traffic directly from a switch. |

Just pick a file and the dashboard does the rest. Within a few seconds, the
charts, tables, and summaries appear.

---

## Finding your way around

The dashboard has three main areas:

- **Left side — the menu.** This is how you move between the different views
  (Overview, packets, protocols, warnings, and so on).
- **Middle — the main stage.** Whatever you select on the left is shown here.
- **Right side — the AI Assistant.** A helper panel you can ask questions to at
  any time. You can slide it open or closed.

Each menu item is described below.

---

## The views

### 📊 Overview

Your starting point and the big picture. It shows headline numbers at a glance —
how much traffic was seen, how many packets, how many devices were talking, and
an overall **risk level** so you immediately know whether things look healthy or
need attention. Small trend charts give you a feel for how activity changed over
time.

**Use it to:** get the "so what?" in ten seconds before digging deeper.

### 📦 Packet Summary

A detailed, searchable list of the individual messages on the network — similar
in spirit to classic network tools. Each row is color-coded by type so patterns
jump out. You can search and filter to focus on exactly what you care about, and
selecting a row reveals a friendly, plain-language explanation of what that
message was doing.

**Use it to:** zoom in on specific conversations or hunt for a particular event.

### 🔗 Protocol Flow Summary

A breakdown of *what kinds* of traffic were on the network and *who* was talking
to whom. It groups related messages into conversations and shows which types of
traffic dominated and which devices were the busiest.

**Use it to:** understand the shape of your network's activity at a glance.

### ⚠️ Anomaly Detection

The dashboard automatically flags anything that looks unusual, risky, or worth a
closer look. Each finding comes with a **severity** — from low to critical — and
a short explanation of why it was flagged. You can filter by severity or search
the findings, and an AI summary ties it all together in plain language.

**Use it to:** quickly see if anything is wrong and how serious it is.

### 📡 Trap Analysis

If your network devices sent out alerts or notifications, this view organizes and
explains them. It highlights the important ones and can connect them back to what
was seen in the traffic, so alerts and evidence sit side by side.

**Use it to:** make sense of device alerts without reading them one by one.

### 💻 Terminal

A built-in console for connecting directly to a network switch — useful for
running live captures or checking the device. This is a more advanced feature;
you can safely ignore it if you're just reviewing a saved capture.

**Use it to:** talk to a switch and pull fresh data when you need it.

---

## The AI Assistant

The panel on the right is your on-demand expert. Ask it a question in everyday
language and it answers based on the data you've loaded. It has three modes,
which you switch between using the small tabs at the top of the panel:

- **💬 Chat** — Ask anything about the current capture: *"Are there any security
  threats?"* or *"Summarize what happened."* Handy shortcut buttons (Stats,
  Security, Full Report, and more) ask common questions for you with one click.
- **📖 RFC / EXOS** — Look up how a protocol is *supposed* to work, or get help
  with switch commands. Great for learning and double-checking.
- **🔌 MCP** — For connecting to a live switch and asking about its current state
  (an advanced option).

You can expand the panel for more room, or close it to focus on the main view.

---

## Handy shortcuts

Once you're comfortable, the keyboard makes navigation faster:

| Key | Action |
|-----|--------|
| `1`–`6` | Jump straight to a view (Overview, Packets, Protocols, Anomalies, Traps, Terminal) |
| `↓` / `↑` (or `J` / `K`) | Move to the next / previous packet |
| `B` | Bookmark the current packet |
| `/` | Jump to the search box |
| `T` | Switch between light and dark themes |
| `⌘K` | Open the quick command search |
| `Esc` | Close any pop-up |

Press the keyboard-shortcuts helper in the dashboard any time to see this list.

---

## A simple first walkthrough

1. Click **⬆ Upload PCAP** and pick a capture file.
2. Land on **Overview** and read the headline numbers and risk level.
3. Check **⚠️ Anomaly Detection** to see if anything was flagged.
4. Open the **AI Assistant** and click **Security** or **Full Report** for a
   plain-English summary.
5. Dive into **Packet Summary** or **Protocol Flow Summary** if you want the
   finer detail.

That's it — you're analyzing your network.

---

## Tips

- **Nothing to configure.** Load a file and the dashboard fills itself in.
- **When in doubt, ask.** The AI Assistant is the fastest way to understand
  anything on screen.
- **Follow the warnings.** The colored severity labels tell you what deserves
  attention first — start with red (critical) and work down.
- **Switch themes** with `T` if you prefer a lighter or darker look.
