# HTTP 200 Isn’t an MCP Result: A 300-Host Discovery Study

Read [the study](https://ojusave.github.io/mcp-discovery-study/) or ARTICLE.md. This repository contains the independent technical report, de-identified dataset and reproduction code.

The report and dataset are archived on [Zenodo (version 1.0.1)](https://doi.org/10.5281/zenodo.25473527). Cite: Save, O. (2026). *HTTP 200 Isn’t an MCP Result: A 300-Host Discovery Study* (Version 1.0.1). Zenodo. https://doi.org/10.5281/zenodo.25473527

## Reproduce the published results offline

    python3 reproduce.py
    python3 -m unittest discover -p 'test_*.py' -v

Python 3.11 or later; no packages or credentials required. The first command checks every published endpoint-level aggregate against observations.csv. The second runs the protocol/safety test suite. SHA256SUMS covers every file in this bundle.

## Contents

- ARTICLE.md and article.html: complete article, including results, scope and links to the full methods.
- observations.csv: 300 de-identified endpoint feature rows; DATA_DICTIONARY.md defines each field and missing value.
- summary.json, claims.json and TABLES.md: aggregates and explicit numerator/denominator records.
- provenance.json and frame-counts.json: collection window, protocol revisions, sample seed and sampling-frame counts.
- scanner.py, test_scanner.py and validate_raw.py: collection code, tests and full private-archive replay validator.
- reproduce.py: independent aggregation from the released CSV.
- validation.json and test-results.txt: completed validation evidence.
- METHODS.md: collection protocol and reproduction instructions.
- CITATION.cff and license files: attribution and release terms.

## Data-access boundary

The full registry pages, selected URL mapping, exact bounded response bytes, request logs and metadata documents are retained in Ojus Save's private research archive. They are deliberately excluded from the public bundle. Public reproduction checks the released feature calculations; auditing byte-level classifications additionally requires that private archive. This is a documented data-access restriction, not a claim of public raw-data availability.
