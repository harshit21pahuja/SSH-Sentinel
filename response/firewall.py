"""Firewall backend abstraction for temporary SSH IP blocking and rollback."""

from __future__ import annotations

import ipaddress
import subprocess
from dataclasses import dataclass
from typing import Callable, Sequence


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
    """Parse and validate that an IP is syntactically valid and not loopback/unspecified/multicast."""
    addr = ipaddress.ip_address(ip_str.strip())
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        raise ValueError(f"Refusing to block protected/non-routable address: {addr}")
    return addr


class FirewallBackend:
    """Constructs and executes block/unblock commands for ufw or iptables."""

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

    def build_block_command(self, ip_str: str) -> list[str]:
        addr = validate_blockable_ip(ip_str)
        if self.backend == "ufw":
            return ["ufw", "insert", "1", "deny", "from", str(addr), "to", "any", "port", "22", "proto", "tcp"]
        tool = "ip6tables" if addr.version == 6 else "iptables"
        return [tool, "-I", "INPUT", "1", "-s", str(addr), "-p", "tcp", "--dport", "22", "-j", "DROP"]

    def build_unblock_command(self, ip_str: str) -> list[str]:
        addr = validate_blockable_ip(ip_str)
        if self.backend == "ufw":
            return ["ufw", "delete", "deny", "from", str(addr), "to", "any", "port", "22", "proto", "tcp"]
        tool = "ip6tables" if addr.version == 6 else "iptables"
        return [tool, "-D", "INPUT", "-s", str(addr), "-p", "tcp", "--dport", "22", "-j", "DROP"]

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
