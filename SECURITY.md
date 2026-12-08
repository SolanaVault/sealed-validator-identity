# Security policy

svi handles the plaintext of a validator identity keypair. Please report anything that could leave
plaintext key material on disk, in swap, in logs, in process arguments or the environment, or could
make svi accept a wrong key, **privately**:

- use GitHub's **"Report a vulnerability"** button on the Security tab of this repository
  (private advisory), and
- do not open a public issue or pull request for it before a fix is available.

Please include the svi version (`svi version`), your OS and filesystem, and what you observed.
Never include a real keypair or passphrase in a report.

What svi does and does not protect against is described in the README
("What svi does not protect against").
