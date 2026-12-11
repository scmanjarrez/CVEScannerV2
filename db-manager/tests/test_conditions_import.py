# SPDX-License-Identifier: GPL-3.0-or-later

"""Check that CVE import stores AND-condition rows from configurations.

No test calls NVD or needs an API key. Each case uses an isolated database
and a temporary raw directory tree.
"""

import asyncio
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Self
from unittest.mock import AsyncMock, patch

from rich.console import Console
from sqlalchemy import select

from db_manager.application.updater import run_database
from db_manager.domain.models import (
    AffectedRecord,
    CveRecord,
    DatabaseArguments,
    DeleteCveRecord,
)
from db_manager.infrastructure.nvd import cve_commands
from db_manager.infrastructure.storage import (
    AffectedModel,
    ConditionModel,
    Database,
    MultiAffectedModel,
)

COMPLETED_AT: str = "2026-10-02T00:00:00.000Z"
AND_CVE: str = "CVE-2026-2001"
OR_CVE: str = "CVE-2026-2002"
PHP_CPE: str = "cpe:2.3:a:php:php:5.2.4:*:*:*:*:*:*:*"
WINDOWS_CPE: str = "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"
APACHE_CPE: str = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"


def _cve_page() -> dict[str, object]:
    """Build the raw CVE page with one AND and one OR configuration.

    Returns:
        JSON-serializable NVD response for the CVE endpoint.
    """
    and_cve = {
        "id": AND_CVE,
        "vulnStatus": "Analyzed",
        "published": "2026-01-01T00:00:00.000",
        "configurations": [
            {
                "operator": "AND",
                "nodes": [
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {"vulnerable": True, "criteria": PHP_CPE}
                        ],
                    },
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {"vulnerable": False, "criteria": WINDOWS_CPE}
                        ],
                    },
                ],
            }
        ],
    }
    or_cve = {
        "id": OR_CVE,
        "vulnStatus": "Analyzed",
        "published": "2026-01-01T00:00:00.000",
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "cpeMatch": [
                            {"vulnerable": True, "criteria": APACHE_CPE}
                        ],
                    }
                ],
            }
        ],
    }
    return {
        "totalResults": 2,
        "startIndex": 0,
        "vulnerabilities": [{"cve": and_cve}, {"cve": or_cve}],
    }


def _cpe_page() -> dict[str, object]:
    """Build the raw CPE page listing every product used by the CVEs.

    Returns:
        JSON-serializable NVD response for the CPE endpoint.
    """
    names = [PHP_CPE, WINDOWS_CPE, APACHE_CPE]
    return {
        "totalResults": len(names),
        "startIndex": 0,
        "products": [{"cpe": {"cpeName": name}} for name in names],
    }


EMPTY_CVE: str = "CVE-2026-2003"
VALID_CVE: str = "CVE-2026-2004"
CVE_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _single_cve_bytes(configurations: list[dict[str, object]]) -> bytes:
    """Build a raw NVD CVE page holding one Analyzed record.

    Args:
        configurations: Configuration objects attached to the CVE.

    Returns:
        UTF-8 encoded JSON response for the CVE endpoint.
    """
    return _page_bytes([_cve_dict(EMPTY_CVE, configurations)])


def _cve_dict(
    cve_id: str, configurations: list[dict[str, object]]
) -> dict[str, object]:
    """Build one raw NVD CVE object with the given configurations.

    Args:
        cve_id: Identifier of the CVE.
        configurations: Configuration objects attached to the CVE.

    Returns:
        JSON-serializable CVE object as returned by NVD.
    """
    return {
        "id": cve_id,
        "vulnStatus": "Analyzed",
        "published": "2026-01-01T00:00:00.000",
        "configurations": configurations,
    }


def _page_bytes(cves: list[dict[str, object]]) -> bytes:
    """Build a raw NVD CVE page holding the given CVE objects.

    Args:
        cves: Raw CVE objects placed in the page.

    Returns:
        UTF-8 encoded JSON response for the CVE endpoint.
    """
    page = {
        "totalResults": len(cves),
        "startIndex": 0,
        "vulnerabilities": [{"cve": cve} for cve in cves],
    }
    return json.dumps(page).encode("utf-8")


def _write_scope(
    raw_dir: Path, endpoint: str, page: dict[str, object]
) -> None:
    """Write one complete single-page scope of the raw NVD tree.

    Args:
        raw_dir: Root directory of the raw NVD tree.
        endpoint: Either 'cves' or 'cpes'.
        page: JSON-serializable page content, also used as the total.
    """
    scope_dir = raw_dir / endpoint / "full"
    scope_dir.mkdir(parents=True, exist_ok=True)
    (scope_dir / "page-00000000.json").write_text(
        json.dumps(page), encoding="utf-8"
    )
    marker = {
        "total_results": page["totalResults"],
        "completed_at": COMPLETED_AT,
    }
    (scope_dir / "complete.json").write_text(
        json.dumps(marker), encoding="utf-8"
    )


class ConditionImportTests(unittest.IsolatedAsyncioTestCase):
    """Check condition rows written by the offline NVD import.

    Use the real updater and SQLite writer; only external services are
    replaced.
    """

    async def asyncSetUp(self: Self) -> None:
        """Create isolated temporary directories for each scenario.

        Keep the database and the raw NVD tree in a temporary directory.
        """
        self.directory: tempfile.TemporaryDirectory[str] = (
            tempfile.TemporaryDirectory()
        )
        self.root = Path(self.directory.name)
        self.raw_dir = self.root / "nvd-raw"
        self.path = self.root / "cve.db"
        _write_scope(self.raw_dir, "cves", _cve_page())
        _write_scope(self.raw_dir, "cpes", _cpe_page())

    async def asyncTearDown(self: Self) -> None:
        """Remove the temporary directory after the workers have finished.

        Run cleanup in a worker thread to avoid blocking the event loop.
        """
        await asyncio.to_thread(self.directory.cleanup)

    async def run_offline(self: Self) -> None:
        """Run the updater on the raw tree with network access forbidden.

        Any attempt to contact NVD fails the test through the patched
        request function.
        """
        console = Console(file=io.StringIO())
        args = DatabaseArguments(
            database=self.path,
            skip_scrape=True,
            nvd_raw=self.raw_dir,
        )
        with (
            patch("db_manager.application.updater.console", console),
            patch("db_manager.infrastructure.nvd.console", console),
            patch("db_manager.infrastructure.nvd.NVD_CPE_PAGE_SIZE", 10),
            patch("db_manager.infrastructure.nvd.NVD_CVE_PAGE_SIZE", 2),
            patch(
                "db_manager.infrastructure.nvd.get_with_retries",
                AsyncMock(side_effect=AssertionError("NVD was contacted")),
            ),
            patch(
                "db_manager.application.updater.update_metasploit",
                AsyncMock(),
            ),
            patch(
                "db_manager.application.updater.update_exploitdb",
                AsyncMock(),
            ),
        ):
            await run_database(args)

    async def test_and_configuration_stores_one_condition(self: Self) -> None:
        """Store one condition for an AND configuration only.

        The AND CVE pairs the vulnerable PHP product with the Windows
        platform. The OR-only CVE must produce no condition rows.
        """
        await self.run_offline()
        async with Database(self.path) as database:
            rows = (
                await database.session.execute(
                    select(ConditionModel.cve_id, ConditionModel.config_idx)
                )
            ).all()
        self.assertEqual(
            sorted(rows),
            [(AND_CVE, 0)],
        )

    async def test_affected_rows_unchanged_by_conditions(self: Self) -> None:
        """Keep affected and multiaffected rows identical to before.

        The AND CVE still gets its exact affected row, and no row is added
        to the multiaffected table.
        """
        await self.run_offline()
        async with Database(self.path) as database:
            affected = (
                (await database.session.execute(select(AffectedModel.cve_id)))
                .scalars()
                .all()
            )
            multiaffected = (
                (
                    await database.session.execute(
                        select(MultiAffectedModel.cve_id)
                    )
                )
                .scalars()
                .all()
            )
        self.assertEqual(sorted(affected), sorted([AND_CVE, OR_CVE]))
        self.assertEqual(multiaffected, [])


def _vulnerable_configurations() -> list[dict[str, object]]:
    """Build one configuration with a vulnerable PHP CPE match.

    Returns:
        Raw NVD configuration list that yields one affected product.
    """
    return [
        {
            "nodes": [
                {
                    "operator": "OR",
                    "cpeMatch": [{"vulnerable": True, "criteria": PHP_CPE}],
                }
            ],
        }
    ]


class EmptyConfigurationUpdateTests(unittest.TestCase):
    """Check CVE commands for empty and malformed configurations.

    Call the NVD CVE command builder directly; no database or network is
    needed to inspect the emitted commands.
    """

    def test_missing_nodes_emits_no_commands(self: Self) -> None:
        """Skip a configuration without nodes in incremental mode.

        The CVE is counted but neither deleted nor created, so its existing
        records are kept.
        """
        count, commands = cve_commands(
            _single_cve_bytes([{}]),
            CVE_URL,
            populate=False,
        )
        self.assertEqual(count, 1)
        self.assertEqual(commands, [])

    def test_mixed_configurations_populate_valid_one(self: Self) -> None:
        """Import only the valid configuration when populating a database.

        The CVE has an empty configuration and a vulnerable one. The CVE
        record and the affected product of the valid one are emitted, with
        no deletion and no error.
        """
        content = _page_bytes(
            [_cve_dict(EMPTY_CVE, [{}, *_vulnerable_configurations()])]
        )
        count, commands = cve_commands(content, CVE_URL, populate=True)
        self.assertEqual(count, 1)
        kinds = [type(command) for command in commands]
        self.assertIn(CveRecord, kinds)
        self.assertNotIn(DeleteCveRecord, kinds)
        affected = [c for c in commands if isinstance(c, AffectedRecord)]
        self.assertEqual(len(affected), 1)
        self.assertEqual(affected[0].cve_id, EMPTY_CVE)

    def test_mixed_configurations_incremental_skips(self: Self) -> None:
        """Keep existing data for a CVE with a configuration lacking nodes.

        The same mixed CVE produces no commands in incremental mode, so
        its existing records are not touched.
        """
        content = _page_bytes(
            [_cve_dict(EMPTY_CVE, [{}, *_vulnerable_configurations()])]
        )
        count, commands = cve_commands(content, CVE_URL, populate=False)
        self.assertEqual(count, 1)
        self.assertEqual(commands, [])

    def test_only_empty_configuration_populates_cve_without_affected(
        self: Self,
    ) -> None:
        """Emit the CVE record but no affected product when populating.

        The single configuration has no nodes, so there is no valid
        configuration to import and no affected product is emitted.
        """
        count, commands = cve_commands(
            _single_cve_bytes([{}]),
            CVE_URL,
            populate=True,
        )
        self.assertEqual(count, 1)
        kinds = [type(command) for command in commands]
        self.assertIn(CveRecord, kinds)
        self.assertNotIn(AffectedRecord, kinds)

    def test_explicit_empty_nodes_retires_cve(self: Self) -> None:
        """Retire the CVE when NVD explicitly lists no configuration nodes.

        The commands delete the old associations and emit the CVE record,
        without any affected product.
        """
        empty_configurations: list[list[dict[str, object]]] = [
            [{"nodes": []}],
            [],
        ]
        for configurations in empty_configurations:
            with self.subTest(configurations=configurations):
                count, commands = cve_commands(
                    _single_cve_bytes(configurations),
                    CVE_URL,
                    populate=False,
                )
                self.assertEqual(count, 1)
                kinds = [type(command) for command in commands]
                self.assertEqual(kinds, [DeleteCveRecord, CveRecord])

    def test_incremental_update_after_malformed_configuration(
        self: Self,
    ) -> None:
        """Rebuild the CVE after a malformed run with real configurations.

        The malformed run emits nothing. The later run must delete the old
        associations, emit the CVE record, and emit the vulnerable product.
        """
        _, skipped = cve_commands(
            _single_cve_bytes([{}]), CVE_URL, populate=False
        )
        self.assertEqual(skipped, [])
        _, commands = cve_commands(
            _single_cve_bytes(_vulnerable_configurations()),
            CVE_URL,
            populate=False,
        )
        kinds = [type(command) for command in commands]
        self.assertEqual(kinds[:2], [DeleteCveRecord, CveRecord])
        affected = [c for c in commands if isinstance(c, AffectedRecord)]
        self.assertEqual(len(affected), 1)
        self.assertEqual(affected[0].cve_id, EMPTY_CVE)

    def test_malformed_cve_does_not_block_valid_cve(self: Self) -> None:
        """Process the valid CVE of a page that also holds a malformed one.

        The page counts both CVEs, and only the valid CVE emits commands.
        """
        content = _page_bytes(
            [
                _cve_dict(EMPTY_CVE, [{}]),
                _cve_dict(VALID_CVE, _vulnerable_configurations()),
            ]
        )
        count, commands = cve_commands(content, CVE_URL, populate=False)
        self.assertEqual(count, 2)
        cve_ids = [c.cve_id for c in commands if isinstance(c, CveRecord)]
        self.assertEqual(cve_ids, [VALID_CVE])
        affected = [c for c in commands if isinstance(c, AffectedRecord)]
        self.assertEqual([c.cve_id for c in affected], [VALID_CVE])
