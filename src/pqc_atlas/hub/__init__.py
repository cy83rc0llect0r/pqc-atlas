"""pqc_atlas hub: the platform layer (workspace inventory, onboarding/classification, connectors, findings workflow, local web UI).

The scanner/collector core is unchanged and remains usable headless. The hub adds a persistent, extensible inventory on top of it:
every discovery path (file upload, pasted list, manual form, connector, active scan) ends in the same asset model, the same
findings model and the same coverage model, so nothing is a disconnected silo.
"""
