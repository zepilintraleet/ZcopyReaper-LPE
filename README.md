# ZcopyReaper

LPE exploit for CVE-2026-43502 in the Linux kernel's RDS zerocopy path.
functional PoC, tested in a VM

------------------------------------------------------------------------------------------------
## Output

Vulnerable kernel:

```
testing...
success!
# whoami
root
```

Patched kernel:

```
testing...
not vulnerable
```
- 5.10.258+, 5.15.209+, 6.1.175+, 6.6.140+, 6.12.88+, 6.18.30+, 7.0.7+ e 7.1-rc3+ patched.

------------------------------------------------------------------------------------------------

## Sources

- https://nebusec.ai/buglist/CVE-2026-43502.md
- https://access.redhat.com/security/cve/cve-2026-43502
- https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?id=3abc8983b2ba
- https://seclists.org/oss-sec/2026/q3/665
- https://www.cve.org/CVERecord?id=CVE-2026-43502

------------------------------------------------------------------------------------------------
