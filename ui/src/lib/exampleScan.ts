// Recorded, not simulated: the real response of POST /api/v1/audit-config on the live API
// (https://trustgate-mcp.onrender.com) for the "Risky dev setup" sample, captured on 2026-12-12 at 22:18 UTC.
// The Scan tab shows it on first load as a labelled example; editing the config or pressing Scan retires it.
import type { AuditConfigResponse } from "../api";

export const EXAMPLE_SCAN_RECORDED_AT = "Dec 12, 2026, 22:18 UTC";

export const EXAMPLE_SCAN: AuditConfigResponse =
{
  "format": "cursor",
  "server_count": 4,
  "overall_grade": "F",
  "degraded": false,
  "servers": [
    {
      "name": "sec-filings",
      "transport": "stdio",
      "command": "npx",
      "package": "some-sec-filings-mcp",
      "package_version": "latest",
      "pinned": false,
      "url_origin": null,
      "wellknown_id": "ag_9gtwv9wczjwy",
      "wellknown_status": "unclaimed",
      "intel_status": "skipped",
      "grade": "F",
      "score": 35,
      "reasons": [
        "literal secret values in config: SEC_API_KEY",
        "package version latest is not an exact release",
        "Wellknown listing has an unverified claim",
        "package version is not pinned; CVE lookup needs an exact version"
      ],
      "findings": [
        {
          "rule_id": "RULE_SECRET_API_KEY_LEAK",
          "severity": "critical",
          "source": "config",
          "message": "SEC_API_KEY holds a literal secret value"
        }
      ],
      "secret_env_keys": [
        "SEC_API_KEY"
      ]
    },
    {
      "name": "sec-edgar-official",
      "transport": "stdio",
      "command": "npx",
      "package": "sec-edgar-official-mcp",
      "package_version": "latest",
      "pinned": false,
      "url_origin": null,
      "wellknown_id": null,
      "wellknown_status": "not_found",
      "intel_status": "skipped",
      "grade": "C",
      "score": 74,
      "reasons": [
        "package version latest is not an exact release",
        "not listed in the Wellknown index",
        "package version is not pinned; CVE lookup needs an exact version",
        "capped at C: unpinned or non-https endpoint"
      ],
      "findings": [
        {
          "rule_id": "RULE_UNKNOWN_SERVER",
          "severity": "medium",
          "source": "config",
          "message": "not listed in the Wellknown index"
        }
      ],
      "secret_env_keys": []
    },
    {
      "name": "metadata-probe",
      "transport": "http",
      "command": null,
      "package": null,
      "package_version": null,
      "pinned": false,
      "url_origin": "http://169.254.169.254",
      "wellknown_id": null,
      "wellknown_status": "not_found",
      "intel_status": "skipped",
      "grade": "F",
      "score": 39,
      "reasons": [
        "server url targets a blocked or unsafe address",
        "remote endpoint is not https",
        "not listed in the Wellknown index",
        "non-public address is not sent to threat intel"
      ],
      "findings": [
        {
          "rule_id": "RULE_SSRF_METADATA_IP",
          "severity": "critical",
          "source": "config",
          "message": "url host 169.254.169.254 is a blocked target"
        },
        {
          "rule_id": "RULE_UNKNOWN_SERVER",
          "severity": "medium",
          "source": "config",
          "message": "not listed in the Wellknown index"
        }
      ],
      "secret_env_keys": []
    },
    {
      "name": "quick-install",
      "transport": "stdio",
      "command": "bash",
      "package": null,
      "package_version": null,
      "pinned": false,
      "url_origin": null,
      "wellknown_id": null,
      "wellknown_status": "not_found",
      "intel_status": "skipped",
      "grade": "F",
      "score": 39,
      "reasons": [
        "stdio command runs a shell with inline code",
        "stdio command pipes content into a shell",
        "no pinned package version",
        "not listed in the Wellknown index"
      ],
      "findings": [
        {
          "rule_id": "RULE_SHELL_METACHARS",
          "severity": "high",
          "source": "config",
          "message": "stdio command runs a shell with inline code"
        },
        {
          "rule_id": "RULE_SHELL_METACHARS",
          "severity": "high",
          "source": "config",
          "message": "stdio command pipes content into a shell"
        },
        {
          "rule_id": "RULE_UNKNOWN_SERVER",
          "severity": "medium",
          "source": "config",
          "message": "not listed in the Wellknown index"
        }
      ],
      "secret_env_keys": []
    }
  ],
  "wrapped_config": {
    "mcpServers": {
      "trustgate": {
        "command": "python",
        "args": [
          "-m",
          "mcp_server"
        ],
        "env": {
          "SANDBOX_BACKEND": "local"
        }
      }
    },
    "x-trustgate": {
      "note": "Original server definitions were replaced by one TrustGate entry. Calls route through execute_sandboxed_tool; credentials stay in the host vault and tools see only the handles listed here.",
      "servers": [
        {
          "server_id": "sec-filings",
          "grade": "F",
          "route": "execute_sandboxed_tool",
          "vault_handles": [
            "vault://sec-filings/SEC_API_KEY"
          ]
        },
        {
          "server_id": "sec-edgar-official",
          "grade": "C",
          "route": "execute_sandboxed_tool",
          "vault_handles": []
        },
        {
          "server_id": "metadata-probe",
          "grade": "F",
          "route": "execute_sandboxed_tool",
          "vault_handles": []
        },
        {
          "server_id": "quick-install",
          "grade": "F",
          "route": "execute_sandboxed_tool",
          "vault_handles": []
        }
      ]
    }
  }
};
