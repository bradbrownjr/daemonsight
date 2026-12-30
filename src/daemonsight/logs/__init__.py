"""Syslog on the hub. The receiver owns its files, separate from state.db."""

# A host posts its journal to the upload address. The type tells it from an upload.
JOURNAL_TYPE = "application/vnd.daemonsight.journal+json"
