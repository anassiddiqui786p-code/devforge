"""
DEVFORGE PEI-LR-03 — SQLite & MySQL Compatibility Layer

Provides:
  1. Engine-specific SQLite (WAL + FTS5) vs MySQL/MariaDB (InnoDB utf8mb4 + FULLTEXT) DDL & query adapters.
  2. Non-destructive MySQL migration templates compatible with both older MySQL 5.7/8.0 and MariaDB 10.4+.
  3. Safe, read-only local MySQL probe (never installs or alters OS services).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import socket
from typing import Any, Dict, List


ENGINE_DIFFERENCES: List[Dict[str, str]] = [
    {
        "feature": "Full-text search",
        "sqlite": "VIRTUAL TABLE ... USING fts5(...) with MATCH and bm25()",
        "mysql": "FULLTEXT INDEX (...) with MATCH(...) AGAINST(... IN BOOLEAN MODE); ignores short stop/min_word tokens (<3-4 chars by default)",
    },
    {
        "feature": "Primary & Foreign Keys (UTF-8)",
        "sqlite": "TEXT PRIMARY KEY accepted unconditionally",
        "mysql": "InnoDB utf8mb4 requires bounded VARCHAR(191) on indexed PK/FK columns",
    },
    {
        "feature": "Auto-increment",
        "sqlite": "INTEGER PRIMARY KEY AUTOINCREMENT",
        "mysql": "BIGINT AUTO_INCREMENT PRIMARY KEY",
    },
    {
        "feature": "Conditional ALTER COLUMN",
        "sqlite": "PRAGMA table_info(...) + ALTER TABLE ADD COLUMN",
        "mysql": "information_schema.COLUMNS check + PREPARE/EXECUTE (portable across MySQL 5.7/8.0 & MariaDB)",
    },
    {
        "feature": "Hardcoded database switch",
        "sqlite": "Single file database (no USE db;)",
        "mysql": "Shared hosting forbids/breaks hardcoded 'USE local_db;'; omit USE statements in portable migrations",
    },
    {
        "feature": "Transactions & Locks",
        "sqlite": "WAL single-writer file lock + busy_timeout",
        "mysql": "InnoDB row-level MVCC locking with explicit START TRANSACTION / COMMIT / ROLLBACK",
    },
]


@dataclass(frozen=True)
class MySQLProbeResult:
    mysql_cli_found: bool
    tcp_3306_listening: bool
    python_driver_available: bool
    integration_status: str  # "MYSQL_INTEGRATION_VERIFIED" | "MYSQL_COMPATIBILITY_IMPLEMENTED_BUT_NOT_INTEGRATION_VERIFIED"
    blocker_reason: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class DatabaseDialectAdapter:
    """Generates portable MySQL 8.0 / MariaDB DDL & queries matching DEVFORGE PEI schema."""

    @staticmethod
    def mysql_schema_statements() -> List[str]:
        return [
            """
            CREATE TABLE IF NOT EXISTS experiences (
                experience_id VARCHAR(191) PRIMARY KEY,
                project_id VARCHAR(191) NOT NULL DEFAULT '',
                root_task_id VARCHAR(191) NOT NULL,
                workflow_id VARCHAR(191) NULL,
                event_id VARCHAR(191) NULL,
                experience_type VARCHAR(120) NOT NULL,
                title VARCHAR(500) NOT NULL,
                problem_description MEDIUMTEXT NOT NULL,
                solution_summary MEDIUMTEXT NOT NULL,
                knowledge_content LONGTEXT NOT NULL,
                knowledge_category VARCHAR(120) NOT NULL DEFAULT 'project_experience',
                prerequisites_json LONGTEXT NOT NULL,
                language VARCHAR(64) NOT NULL DEFAULT '',
                framework VARCHAR(120) NOT NULL DEFAULT '',
                tools_used_json LONGTEXT NOT NULL,
                execution_environment VARCHAR(255) NOT NULL DEFAULT '',
                verification_status VARCHAR(64) NOT NULL DEFAULT 'OBSERVED',
                quality_score DOUBLE NOT NULL DEFAULT 0.0,
                confidence DOUBLE NOT NULL DEFAULT 0.5,
                version_context VARCHAR(255) NOT NULL DEFAULT '',
                retrieval_metadata_json LONGTEXT NOT NULL,
                is_failed_approach TINYINT(1) NOT NULL DEFAULT 0,
                audit_notes TEXT NOT NULL,
                source_type VARCHAR(120) NOT NULL DEFAULT 'desktop',
                source_reference VARCHAR(500) NOT NULL DEFAULT '',
                model_id VARCHAR(191) NULL,
                adapter_sha256 VARCHAR(128) NULL,
                created_at VARCHAR(64) NOT NULL,
                updated_at VARCHAR(64) NOT NULL,
                INDEX idx_mysql_exp_status (verification_status, updated_at),
                INDEX idx_mysql_exp_proj (project_id, knowledge_category),
                FULLTEXT INDEX ft_mysql_experiences (title, problem_description, solution_summary, knowledge_content)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """.strip(),
            """
            CREATE TABLE IF NOT EXISTS experience_steps (
                step_id VARCHAR(191) PRIMARY KEY,
                experience_id VARCHAR(191) NOT NULL,
                sequence_number INT NOT NULL,
                action_type VARCHAR(120) NOT NULL,
                action_description TEXT NOT NULL,
                input_summary TEXT NOT NULL,
                output_summary TEXT NOT NULL,
                verification_result VARCHAR(255) NOT NULL DEFAULT '',
                created_at VARCHAR(64) NOT NULL,
                INDEX idx_mysql_steps_exp (experience_id, sequence_number),
                CONSTRAINT fk_mysql_steps_exp FOREIGN KEY (experience_id) REFERENCES experiences(experience_id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """.strip(),
            """
            CREATE TABLE IF NOT EXISTS experience_evidence (
                evidence_id VARCHAR(191) PRIMARY KEY,
                experience_id VARCHAR(191) NOT NULL,
                evidence_type VARCHAR(120) NOT NULL,
                artifact_reference VARCHAR(500) NOT NULL DEFAULT '',
                checksum VARCHAR(128) NULL,
                verification_details TEXT NOT NULL,
                timestamp_utc VARCHAR(64) NOT NULL,
                CONSTRAINT fk_mysql_ev_exp FOREIGN KEY (experience_id) REFERENCES experiences(experience_id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """.strip(),
            """
            CREATE TABLE IF NOT EXISTS architecture_decision_records (
                adr_id VARCHAR(191) PRIMARY KEY,
                project_context VARCHAR(500) NOT NULL,
                decision_title VARCHAR(500) NOT NULL,
                category VARCHAR(120) NOT NULL,
                selected_technology VARCHAR(255) NOT NULL,
                requirements_satisfied_json LONGTEXT NOT NULL,
                alternatives_json LONGTEXT NOT NULL,
                tradeoffs_json LONGTEXT NOT NULL,
                compatibility_concerns_json LONGTEXT NOT NULL,
                cost_infra_implications TEXT NOT NULL,
                risks_json LONGTEXT NOT NULL,
                rationale TEXT NOT NULL,
                change_conditions_json LONGTEXT NOT NULL,
                verification_status VARCHAR(64) NOT NULL DEFAULT 'AUDITED',
                created_at VARCHAR(64) NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """.strip(),
            """
            CREATE TABLE IF NOT EXISTS debugging_sessions (
                debug_id VARCHAR(191) PRIMARY KEY,
                root_task_id VARCHAR(191) NOT NULL,
                experience_id VARCHAR(191) NULL,
                current_stage VARCHAR(64) NOT NULL DEFAULT 'OBSERVE',
                symptom TEXT NOT NULL,
                environment_json LONGTEXT NOT NULL,
                reproduction_steps_json LONGTEXT NOT NULL,
                evidence_json LONGTEXT NOT NULL,
                suspected_causes_json LONGTEXT NOT NULL,
                confirmed_root_cause TEXT NOT NULL,
                fix_summary TEXT NOT NULL,
                regression_test TEXT NOT NULL,
                final_result VARCHAR(64) NOT NULL DEFAULT 'OPEN',
                learned_experience_id VARCHAR(191) NULL,
                created_at VARCHAR(64) NOT NULL,
                updated_at VARCHAR(64) NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """.strip(),
        ]

    @staticmethod
    def mysql_fulltext_query_sql() -> str:
        return (
            "SELECT *, MATCH(title, problem_description, solution_summary, knowledge_content) "
            "AGAINST(? IN BOOLEAN MODE) AS ft_score "
            "FROM experiences "
            "WHERE MATCH(title, problem_description, solution_summary, knowledge_content) AGAINST(? IN BOOLEAN MODE) "
            "ORDER BY ft_score DESC LIMIT ?"
        )

    @staticmethod
    def probe_mysql_environment() -> MySQLProbeResult:
        from pathlib import Path
        mysql_cli = Path(r"C:\xampp\mysql\bin\mysql.exe").exists()
        driver_ok = False
        for mod in ("pymysql", "mysql.connector", "MySQLdb"):
            try:
                __import__(mod)
                driver_ok = True
                break
            except Exception:
                pass

        listening = False
        try:
            with socket.create_connection(("127.0.0.1", 3306), timeout=0.6):
                listening = True
        except Exception:
            listening = False

        if listening and (driver_ok or mysql_cli):
            return MySQLProbeResult(
                mysql_cli_found=mysql_cli,
                tcp_3306_listening=True,
                python_driver_available=driver_ok,
                integration_status="MYSQL_INTEGRATION_READY",
                blocker_reason="",
            )

        reasons: List[str] = []
        if not listening:
            reasons.append("Local MySQL/MariaDB server is not listening on 127.0.0.1:3306 (OS services not started/modified per safety constraint)")
        if not driver_ok:
            reasons.append("No Python MySQL DB-API driver (pymysql/mysql-connector/MySQLdb) installed")
        return MySQLProbeResult(
            mysql_cli_found=mysql_cli,
            tcp_3306_listening=listening,
            python_driver_available=driver_ok,
            integration_status="MYSQL_COMPATIBILITY_IMPLEMENTED_BUT_NOT_INTEGRATION_VERIFIED",
            blocker_reason="; ".join(reasons),
        )
