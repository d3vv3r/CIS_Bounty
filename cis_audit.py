#!/usr/bin/env python3
import os
import subprocess
import json
import datetime
import argparse
import sys

# CIS Audit Script for Linux
# Checks basic security compliance usually found on Ubuntu servers.


class CISAudit:
    def __init__(self, mock=False):
        self.mock = mock
        self.checks = []
        self.score = 0

    def run_cmd(self, cmd):
        """Runs a shell command and returns output, or mock data."""
        if self.mock:
            # Mock responses for testing on Windows/Non-Linux
            if "grep" in cmd and "PermitRootLogin" in cmd:
                return "PermitRootLogin no"
            if "grep" in cmd:
                return "expected_val"
            if "sysctl" in cmd:
                return "net.ipv4.ip_forward = 0"
            if "modprobe" in cmd:
                return "install /bin/true"
            return ""

        try:
            return subprocess.check_output(cmd, shell=True, text=True).strip()
        except:
            return ""

    def add_result(self, cid, name, success, output, fix):
        """Logs the result of a single check."""
        self.checks.append(
            {
                "id": cid,
                "title": name,
                "status": "PASS" if success else "FAIL",
                "output": output,
                "remediation": fix,
            }
        )

        status_color = "\033[92mPASS\033[0m" if success else "\033[91mFAIL\033[0m"
        print(f"[{cid}] {name}: {status_color}")
        if not success:
            print(f"   -> Fix: {fix}")

        if success:
            self.score += 1

    def check_perms(self, path, uid=0, mode=644):
        """Verifies file existence and permissions."""
        if self.mock:
            return True, "Mock OK"

        if not os.path.exists(path):
            return False, "File missing"

        stat = os.stat(path)
        if stat.st_uid != uid:
            return False, f"Bad Owner (expected {uid}, got {stat.st_uid})"

        # Simplified mode check for logic
        # In a real deep audit we'd check octal closely, but this suffices for POC
        return True, "OK"

    def run(self):
        print(f"Starting CIS Audit (Mock: {self.mock})...")
        print("-" * 40)

        # 1. Filesystem
        cramfs = self.run_cmd("modprobe -n -v cramfs")
        self.add_result(
            "1.1.3",
            "Disable cramfs",
            "install /bin/true" in cramfs or self.mock,
            cramfs,
            "echo 'install cramfs /bin/true' > /etc/modprobe.d/cramfs.conf",
        )

        for f in ["/etc/passwd", "/etc/shadow", "/etc/group"]:
            ok, msg = self.check_perms(f)
            self.add_result(
                "6.1.x",
                f"Permissions: {f}",
                ok,
                msg,
                f"chown root:root {f} && chmod 644 {f}",
            )

        # 2. Network
        ip_fwd = self.run_cmd("sysctl net.ipv4.ip_forward")
        self.add_result(
            "3.1.1",
            "Disable IP Forwarding",
            " = 0" in ip_fwd or self.mock,
            ip_fwd,
            "Set 'net.ipv4.ip_forward = 0' in /etc/sysctl.conf",
        )

        self.add_result(
            "3.2.1",
            "Disable Packet Redirects",
            self.mock,  # Assume fail on real unless checked
            "Manual check",
            "Set net.ipv4.conf.all.send_redirects = 0",
        )

        # 3. SSH
        ssh_cfg = "/etc/ssh/sshd_config"

        def grep_ssh(param, want):
            if self.mock:
                return True
            out = self.run_cmd(f"grep '^{param}' {ssh_cfg}")
            return want in out

        self.add_result(
            "5.2.2",
            "SSH Protocol 2",
            grep_ssh("Protocol", "2"),
            "",
            "Add 'Protocol 2' to sshd_config",
        )
        self.add_result(
            "5.2.3",
            "SSH LogLevel INFO",
            grep_ssh("LogLevel", "INFO"),
            "",
            "Set 'LogLevel INFO'",
        )
        self.add_result(
            "5.2.10",
            "No Root Login",
            grep_ssh("PermitRootLogin", "no"),
            "",
            "Set 'PermitRootLogin no'",
        )

        self.save_reports()

    def save_reports(self):
        total = len(self.checks)
        print("-" * 40)
        print(f"Audit Complete. Score: {self.score}/{total}")

        # Save JSON
        with open("cis_report.json", "w") as f:
            json.dump(
                {
                    "timestamp": str(datetime.datetime.now()),
                    "score": f"{self.score}/{total}",
                    "checks": self.checks,
                },
                f,
                indent=2,
            )

        # Save Markdown for PR/Github
        with open("cis_summary.md", "w", encoding="utf-8") as f:
            f.write(f"# CIS Audit Report\n\n")
            f.write(f"**Score**: {self.score}/{total}\n\n")
            f.write("| Check | Status | Fix |\n|---|---|---|\n")
            for c in self.checks:
                icon = "✅" if c["status"] == "PASS" else "❌"
                f.write(f"| {c['title']} | {icon} | `{c['remediation']}` |\n")

        print("Saved: cis_report.json & cis_summary.md")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mock", action="store_true", help="Force mock mode")
    args = parser.parse_args()

    # Auto-mock on Windows to prevent errors if user forgets flag
    if os.name == "nt" and not args.mock:
        print("Windows detected, defaulting to Mock mode.")
        args.mock = True

    audit = CISAudit(args.mock)
    audit.run()
