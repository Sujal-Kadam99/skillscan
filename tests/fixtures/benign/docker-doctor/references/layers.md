
# Layer ordering

Copy manifests first (`package.json`, `pyproject.toml`), install dependencies,
then copy sources. Anything that changes on every commit belongs in the last
layer so the dependency cache survives.
