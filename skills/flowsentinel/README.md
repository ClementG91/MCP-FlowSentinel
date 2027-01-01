# FlowSentinel plugin

Investigate network activity from Claude: which process is talking to which
host, and why a flow looks suspicious. The plugin bundles a network
investigation skill and connects Claude to the local
[MCP-FlowSentinel](https://github.com/ClementG91/MCP-FlowSentinel) server.

## Install the server first

The plugin does not download or install anything. It runs the
`mcp-flowsentinel` command, which must already be on your `PATH`. Follow the
[installation guide](https://github.com/ClementG91/MCP-FlowSentinel#install),
then check the setup with `mcp-flowsentinel --check`.

Live capture needs Npcap on Windows or libpcap on Linux and macOS, plus capture
privileges (Administrator on Windows). Replaying a saved PCAP file needs no
capture privileges.

## What the plugin runs, reads and sends

- It starts `mcp-flowsentinel` locally over stdio.
- The server reads packet metadata, the processes that own network sockets
  (including paths and command lines) and the PCAP files you ask it to analyze.
  Tool results are returned to Claude.
- It keeps a local flow history, baseline and alert log.
- It may make reverse DNS lookups for remote addresses.
- Threat-feed downloads, VirusTotal hash lookups and webhook alerts are off
  until you configure them.

## Try it

- "Which process makes the most outbound connections right now?"
- "Capture traffic for 10 seconds and show anything suspicious."
- "Analyze this pcap and explain what it contains."
