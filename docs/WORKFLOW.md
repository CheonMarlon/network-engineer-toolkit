# Network Incident Workflow

The toolkit follows this sequence:

1. Create/open a case.
2. Select the incident workflow.
3. Run only targeted diagnostics relevant to that workflow.
4. Store structured evidence and findings in the case JSON.
5. Present confidence and a recommended next step.
6. Do not silently perform repairs.
7. Re-run verification after an approved action.
8. Export the case for school labs, tickets, or work documentation.

Core runtime dependencies are Windows built-ins plus Python standard library. The compiled EXE bundles Python so a target PC does not need Python or pip.
