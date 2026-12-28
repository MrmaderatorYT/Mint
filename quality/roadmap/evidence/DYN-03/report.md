# DYN-03 · Adapter qualification in progress

Apple LLDB-DAP 1700.0.9.502 on macOS returned a successful initialize response containing 30 capability fields, `request_seq=1` and `seq=0`. Mint previously rejected it with `non-monotonic DAP sequence`. An initialization-only local check now reaches the connected state, exposes the attach action, reports no established target or address mapping, and disconnects. No program was launched or attached. Mint opened its own demo library as data.

The compatibility path allows zero numbering starting with an initialize response. Once a positive sequence is received, future numbers must increase. Request identity, command, JSON validation and refusal of reverse requests still apply. The native regression includes a zero first event, mismatched response ID, return to zero after positive numbering and a repeated positive number. The two CTests `debugger_protocols` and `debugger_portability` passed. Their loopback protocol peers are fixtures.

The installed Apple adapter was checked over its standard streams with exactly one initialize frame. The run does not qualify a real GDB-compatible server, attach, target exit, concurrent events or failure handling on either real backend. DYN-03 stays open.
