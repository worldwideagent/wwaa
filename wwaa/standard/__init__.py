"""The rules of the WWAP standard as pure functions and small state machines.

Nothing here opens a network connection, reads a clock or writes a file. The caller
passes the time and keeps the results. The documents of the standard decide every
byte and every decision. `data.versions()` says which of them this package follows.
"""
