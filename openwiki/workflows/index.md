# Files

- [Investigation lifecycle](investigation-lifecycle.md) - Traces workspace creation, task launch and handover, shell admission, timeout enforcement, and verified closure across the CLI, Lambda, ECS, and EFS. Also explains how the create-investigation Lambda is packaged separately from the session image.
- [Trusted Actions execution pipeline](trusted-actions-execution.md) - Traces a trusted action from CLI/API request (rta action run or any direct POST .../{action}/run) through persistence, worker-pool claiming, scope-based authorization, and cluster execution, to the always-written audit record and the polled result.
- [Verified investigation closure](verified-closure.md) - How Boundary records a close request, distinguishes task shutdown sync from verified backup, and reports cleanup independently.
