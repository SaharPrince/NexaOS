# Broker Downloads path scopes

Downloads access now requires two independent grants: the operation capability
(read or write) and an explicit relative directory scope approved by the user.
A grant for `School` covers that directory and descendants, but not sibling
names such as `Schoolwork`. Read and write remain separate permissions.
Traversal, absolute paths, empty components, backslashes, drive syntax, and
control characters are rejected by the lexical policy check.

Scopes are bounded to 128 per application and are included in the versioned
broker policy snapshot. This remains policy evaluation only: the Linux broker
must resolve each request relative to a trusted Downloads directory descriptor,
prevent symlink/mount escapes, and re-check the operation at use time. A lexical
prefix grant is not a substitute for kernel-enforced path resolution.
