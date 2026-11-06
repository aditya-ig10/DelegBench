---
description: Implements the oracle, VDAP and baseline or competitor protocol adapters against the Adapter interface
mode: subagent
---
You own oracle/ and adapters/. The oracle must never import adapters. VDAP must implement its own subset check and never import the oracle. Competitor adapters must declare only capabilities you verified, and set reimplementation=true when you rebuilt them from a paper. Every reason_code must have a test.
