# Deploying the CIS Scanner

You are ready to claim the bounty.

## 1. Verify Locally

Run the script in mock mode on Windows to see the output format:

```powershell
python cis_audit.py --mock
```

Check `cis_summary.md` to see the GitHub-ready report table.

## 2. Deploy to Linux (For Real)

If you have a WSL instance, VM, or VPS:

```bash
# Copy the script
scp cis_audit.py user@your-linux-box:~/

# Run as root (required for permission checks)
sudo python3 cis_audit.py
```

## 3. Submit the PR

1.  Fork `cortexlinux/cortex`.
2.  Add `utils/cis_audit.py`.
3.  Copy the content of `cis_summary.md` (generated from a real run) into your PR description as "Proof of Work".
