# Copyright 2026 The TRP Authors
# SPDX-License-Identifier: Apache-2.0
# Image for Smithery stdio hosting of the TRP tools server. Needs the trust-requirements-profile release that
# installs the trp-mcp-server console script.
FROM python:3.12-slim
RUN pip install --no-cache-dir "trust-requirements-profile[mcp-server]==0.9.0"
CMD ["trp-mcp-server"]
