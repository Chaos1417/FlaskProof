from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True, kw_only=True)
class Controls:
    sqli_parameterized: bool = False
    xss_escape: bool = False
    redirect_allowlist: bool = False
    traversal_safe: bool = False
    command_safe: bool = False
    csrf_tokens: bool = False
    owner_checks: bool = False
    admin_role_check: bool = False
    session_rotate: bool = False
    cookie_httponly: bool = False
    cookie_samesite: bool = False
    security_headers: bool = False
    cors_allowlist: bool = False
    debug_off: bool = False
    error_handler: bool = False

    @classmethod
    def vulnerable(cls) -> Controls:
        return cls()

    @classmethod
    def hardened(cls) -> Controls:
        return cls(
            sqli_parameterized=True,
            xss_escape=True,
            redirect_allowlist=True,
            traversal_safe=True,
            command_safe=True,
            csrf_tokens=True,
            owner_checks=True,
            admin_role_check=True,
            session_rotate=True,
            cookie_httponly=True,
            cookie_samesite=True,
            security_headers=True,
            cors_allowlist=True,
            debug_off=True,
            error_handler=True,
        )

    def is_hardened(self) -> bool:
        return all(
            (
                self.sqli_parameterized,
                self.xss_escape,
                self.redirect_allowlist,
                self.traversal_safe,
                self.command_safe,
                self.csrf_tokens,
                self.owner_checks,
                self.admin_role_check,
                self.session_rotate,
                self.cookie_httponly,
                self.cookie_samesite,
                self.security_headers,
                self.cors_allowlist,
                self.debug_off,
                self.error_handler,
            )
        )

    def weak_flag_names(self) -> tuple[str, ...]:
        names: tuple[str, ...] = (
            "sqli_parameterized",
            "xss_escape",
            "redirect_allowlist",
            "traversal_safe",
            "command_safe",
            "csrf_tokens",
            "owner_checks",
            "admin_role_check",
            "session_rotate",
            "cookie_httponly",
            "cookie_samesite",
            "security_headers",
            "cors_allowlist",
            "debug_off",
            "error_handler",
        )
        return tuple(name for name in names if not getattr(self, name))

    def flag_names(self) -> tuple[str, ...]:
        return tuple(
            sorted(
                (
                    "sqli_parameterized",
                    "xss_escape",
                    "redirect_allowlist",
                    "traversal_safe",
                    "command_safe",
                    "csrf_tokens",
                    "owner_checks",
                    "admin_role_check",
                    "session_rotate",
                    "cookie_httponly",
                    "cookie_samesite",
                    "security_headers",
                    "cors_allowlist",
                    "debug_off",
                    "error_handler",
                )
            )
        )
