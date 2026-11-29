# Runtime admission coordinator

The runtime admission coordinator joins the sandbox plan compiler and aggregate
resource budget into one admission decision. It compiles the app-bound sandbox
plan first, then attempts a transactional resource reservation. Invalid policy
or an invalid cgroup plan therefore cannot consume budget; a rejected aggregate
reservation preserves the prior reservation.

Releasing a reservation is an explicit supervisor action and is documented to
occur only after the process tree is confirmed stopped. The controller itself
cannot prove process exit and does not perform kernel operations. The returned
plan remains declarative and never authorizes execution.
