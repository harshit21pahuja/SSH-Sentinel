"""Firewall backend abstraction for temporary SSH IP blocking and rollback."""

from __future__ import annotations

import ipaddress
import subprocess
from dataclasses import dataclass
from typing import Callable, Sequence

RULE_TAG = "ssh-sentinel-block"


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


CommandRunner = Callable[[Sequence[str]], CommandResult]


def default_command_runner(cmd: Sequence[str]) -> CommandResult:
    """Execute a firewall command without shell interpolation."""
    proc = subprocess.run(list(cmd), capture_output=True, text=True, check=False)
    return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def validate_blockable_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse and validate that an IP is syntactically valid and not protected/non-routable."""
    addr = ipaddress.ip_address(ip_str.strip())
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        raise ValueError(f"Refusing to block protected/non-routable address: {addr}")
    return addr


class FirewallBackend:
    """Constructs and executes tagged block/unblock commands for ufw or iptables."""

    def __init__(
        self,
        backend: str = "ufw",
        dry_run: bool = True,
        runner: CommandRunner = default_command_runner,
    ) -> None:
        if backend not in ("ufw", "iptables"):
            raise ValueError(f"Unsupported firewall backend: {backend}")
        self.backend = backend
        self.dry_run = dry_run
        self.runner = runner

    def with_backend(self, backend: str) -> FirewallBackend:
        """Return a FirewallBackend with the requested backend, preserving dry_run and runner."""
        if backend == self.backend:
            return self
        return FirewallBackend(backend=backend, dry_run=self.dry_run, runner=self.runner)

    def build_block_command(self, ip_str: str) -> list[str]:
        addr = validate_blockable_ip(ip_str)
        if self.backend == "ufw":
            return [
                "ufw", "insert", "1", "deny", "from", str(addr),
                "to", "any", "port", "22", "proto", "tcp", "comment", RULE_TAG,
            ]
        tool = "ip6tables" if addr.version == 6 else "iptables"
        return [
            tool, "-I", "INPUT", "1", "-s", str(addr), "-p", "tcp", "--dport", "22",
            "-m", "comment", "--comment", RULE_TAG, "-j", "DROP",
        ]

    def build_unblock_command(self, ip_str: str) -> list[str]:
        addr = validate_blockable_ip(ip_str)
        if self.backend == "ufw":
            return [
                "ufw", "delete", "deny", "from", str(addr),
                "to", "any", "port", "22", "proto", "tcp", "comment", RULE_TAG,
            ]
        tool = "ip6tables" if addr.version == 6 else "iptables"
        return [
            tool, "-D", "INPUT", "-s", str(addr), "-p", "tcp", "--dport", "22",
            "-m", "comment", "--comment", RULE_TAG, "-j", "DROP",
        ]

    def block_ip(self, ip_str: str) -> tuple[list[str], CommandResult]:
        cmd = self.build_block_command(ip_str)
        if self.dry_run:
            return cmd, CommandResult(returncode=0, stdout=f"[DRY-RUN] {' '.join(cmd)}")
        res = self.runner(cmd)
        if res.returncode != 0:
            raise RuntimeError(f"Block command failed ({' '.join(cmd)}): {res.stderr.strip()}")
        return cmd, res

    def unblock_ip(self, ip_str: str) -> tuple[list[str], CommandResult]:
        cmd = self.build_unblock_command(ip_str)
        if self.dry_run:
            return cmd, CommandResult(returncode=0, stdout=f"[DRY-RUN] {' '.join(cmd)}")
        res = self.runner(cmd)
        if res.returncode != 0:
            raise RuntimeError(f"Unblock command failed ({' '.join(cmd)}): {res.stderr.strip()}")
        return cmd, res
