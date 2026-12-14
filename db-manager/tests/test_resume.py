# SPDX-License-Identifier: GPL-3.0-or-later

"""Exercise durable NVD resumption with SQLite and simulated responses.

No test calls NVD or needs an API key. Each case uses an isolated database.
"""

import asyncio
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Self
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlsplit

import httpx2
from rich.console import Console
from sqlalchemy import func, select

from db_manager.application.updater import run_database
from db_manager.constants import MAX_HTTP_RETRIES
from db_manager.domain.models import (
    AffectedRecord,
    CveRecord,
    DatabaseArguments,
    NvdPageBatch,
    NvdSyncState,
    WorkerCommand,
)
from db_manager.infrastructure.network import AsyncRateLimiter
from db_manager.infrastructure.storage import (
    AffectedModel,
    CveModel,
    Database,
    NvdPageModel,
    ProductModel,
)
from db_manager.infrastructure.writer import populate_database_worker

_real_sleep = asyncio.sleep
_INTERIOR_OFFSET = 2
_FINAL_CPE_OFFSET = 4
_MALFORMED_CVE_OFFSET = 4
_MALFORMED_CVE_ID = "CVE-2026-1004"


async def _skip_backoff(delay: float) -> None:
    """Yield to the event loop without honouring retry backoff delays.

    Args:
        delay: Requested backoff in seconds, ignored by the test.
    """
    del delay
    await _real_sleep(0)


class SimulatedInterruptError(RuntimeError):
    """Stop a download after earlier pages have been committed.

    Raise from the fake transport to exercise the real failure path.
    """


class FakeNvd:
    """Provide small paginated responses and a controllable interruption.

    Attributes:
        fail_endpoint: Collection interrupted at its second page.
        page_requests: Requested collection names and offsets.
        invalid_page: Whether the response contains an incorrect offset.
        short_page: Whether a data page is truncated.
        short_page_attempts: Data-page responses still to be truncated.
        overcount_total: Extra CPE records announced by totalResults.
        pause_endpoint: Collection paused on its second page for cancellation.
        paused: Event announcing that the download can be cancelled.
        release: Event keeping the simulated request suspended.
        urls: Metadata and page URLs used to verify fixed query windows.
        confirmed_short_interior: Short cpes page at offset two, confirmed.
        confirmed_truncated_attempts: Final cpes page responses still to be
            returned with one record and a confirming resultsPerPage of one.
        malformed_configuration_cve: Whether one CVE on the page after the
            second cves page has a configuration without nodes before its
            valid configuration. The cves collection then has one more page.
    """

    def __init__(self: Self, fail_endpoint: str | None = None) -> None:
        """Initialize the simulated transport.

        Args:
            fail_endpoint: Collection to interrupt, or None for success.
        """
        self.fail_endpoint = fail_endpoint
        self.page_requests: list[tuple[str, int]] = []
        self.invalid_page = False
        self.short_page = False
        self.short_page_attempts: int = 0
        self.overcount_total: int = 0
        self.pause_endpoint: str | None = None
        self.paused = asyncio.Event()
        self.release = asyncio.Event()
        self.urls: list[str] = []
        self.confirmed_short_interior: bool = False
        self.confirmed_truncated_attempts: int = 0
        self.malformed_configuration_cve: bool = False

    async def get(
        self: Self,
        client: httpx2.AsyncClient,
        url: str,
        rate_limiter: AsyncRateLimiter,
        headers: dict[str, str] | None = None,
    ) -> httpx2.Response:
        """Respond to metadata or page requests without using the network.

        Args:
            client: Unused production HTTP client.
            url: NVD metadata or data-page URL.
            rate_limiter: Unused production request limiter.
            headers: Unused request headers.

        Returns:
            A realistic NVD response containing synthetic records.

        Raises:
            SimulatedInterruptError: At the configured interruption point.
        """
        del client, rate_limiter, headers
        await asyncio.sleep(0)
        self.urls.append(url)
        parsed = urlsplit(url)
        parameters = parse_qs(parsed.query)
        endpoint = parsed.path.split("/")[-2]
        start = int(parameters["startIndex"][0])
        page_size = int(parameters["resultsPerPage"][0])
        total = self._total(endpoint)
        payload: dict[str, object] = {
            "totalResults": total,
            "startIndex": start,
        }
        if page_size != 1:
            self.page_requests.append((endpoint, start))
            if endpoint == self.fail_endpoint and start == page_size:
                raise SimulatedInterruptError
            if endpoint == self.pause_endpoint and start == page_size:
                self.paused.set()
                await self.release.wait()
            if self.invalid_page:
                payload["startIndex"] = start + 1
        stop = min(
            start + self._record_limit(endpoint, start, page_size), total
        )
        if self.short_page and page_size != 1:
            stop = start
        if self.short_page_attempts > 0 and page_size != 1:
            self.short_page_attempts -= 1
            stop = start
        payload.update(self._confirmed_fields(endpoint, start, page_size))
        if endpoint == "cpes":
            payload["products"] = [
                {"cpe": {"cpeName": f"cpe:2.3:a:vendor:product:{i}:*"}}
                for i in range(start, stop)
            ]
        else:
            payload["vulnerabilities"] = [
                self._cve_entry(i) for i in range(start, stop)
            ]
        if endpoint == "cpes" and self.overcount_total > 0:
            payload["totalResults"] = total + self.overcount_total
            if page_size != 1:
                payload["resultsPerPage"] = stop - start
        return httpx2.Response(200, content=json.dumps(payload).encode())

    def _total(self: Self, endpoint: str) -> int:
        """Return the number of records announced for a collection.

        Args:
            endpoint: NVD collection name of the request.

        Returns:
            Six for cpes or for a malformed-configuration scenario, else four.
        """
        if endpoint == "cpes" or self.malformed_configuration_cve:
            return 6
        return 4

    def _cve_entry(self: Self, index: int) -> dict[str, object]:
        """Build one synthetic analyzed CVE with a vulnerable criteria.

        Args:
            index: Sequential number used to derive the CVE and product.

        Returns:
            An NVD vulnerability entry, optionally with a malformed
            configuration that lacks nodes before the valid one.
        """
        valid: dict[str, object] = {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": (
                                f"cpe:2.3:a:vendor:product:{index}:*"
                            ),
                        }
                    ]
                }
            ]
        }
        configurations: list[dict[str, object]] = [valid]
        if self.malformed_configuration_cve and index == _MALFORMED_CVE_OFFSET:
            configurations = [{}, valid]
        return {
            "cve": {
                "id": f"CVE-2026-{1000 + index}",
                "vulnStatus": "Analyzed",
                "published": "2026-01-01T00:00:00.000",
                "configurations": configurations,
            }
        }

    def _is_confirmed_truncated_final(
        self: Self, endpoint: str, start: int, page_size: int
    ) -> bool:
        """Report whether a response is a truncated final cpes page.

        Args:
            endpoint: NVD collection name of the request.
            start: Requested startIndex of the page.
            page_size: Requested resultsPerPage of the page.

        Returns:
            True while the final cpes page must still be returned truncated.
        """
        return (
            endpoint == "cpes"
            and start == _FINAL_CPE_OFFSET
            and page_size != 1
            and self.page_requests.count((endpoint, start))
            <= self.confirmed_truncated_attempts
        )

    def _is_confirmed_short_interior(
        self: Self, endpoint: str, start: int, page_size: int
    ) -> bool:
        """Report whether a response is a confirmed short cpes page.

        Args:
            endpoint: NVD collection name of the request.
            start: Requested startIndex of the page.
            page_size: Requested resultsPerPage of the page.

        Returns:
            True when the cpes page at offset two must be returned short.
        """
        return (
            self.confirmed_short_interior
            and endpoint == "cpes"
            and start == _INTERIOR_OFFSET
            and page_size != 1
        ) or self._is_confirmed_truncated_final(endpoint, start, page_size)

    def _record_limit(
        self: Self, endpoint: str, start: int, page_size: int
    ) -> int:
        """Return how many records a response may contain.

        Args:
            endpoint: NVD collection name of the request.
            start: Requested startIndex of the page.
            page_size: Requested resultsPerPage of the page.

        Returns:
            One for the confirmed short interior page, otherwise page_size.
        """
        if self._is_confirmed_short_interior(endpoint, start, page_size):
            return 1
        return page_size

    def _confirmed_fields(
        self: Self, endpoint: str, start: int, page_size: int
    ) -> dict[str, int]:
        """Return the resultsPerPage field confirming a short interior page.

        Args:
            endpoint: NVD collection name of the request.
            start: Requested startIndex of the page.
            page_size: Requested resultsPerPage of the page.

        Returns:
            A resultsPerPage mapping for the short page, or an empty mapping.
        """
        if self._is_confirmed_short_interior(endpoint, start, page_size):
            return {"resultsPerPage": 1}
        return {}


class ResumeTests(unittest.IsolatedAsyncioTestCase):
    """Check interruption, checkpoint durability, and changing catalogues.

    Use the real updater, queue consumer, and SQLite transaction boundaries.
    """

    async def asyncSetUp(self: Self) -> None:
        """Create a fresh SQLite schema for each scenario.

        Keep all downloaded records and checkpoints in a temporary file.
        """
        self.directory: tempfile.TemporaryDirectory[str] = (
            tempfile.TemporaryDirectory()
        )
        self.path = Path(self.directory.name) / "cve.db"
        self.args = DatabaseArguments(database=self.path, skip_scrape=True)
        async with Database(self.path) as database:
            await database.setup()

    async def asyncTearDown(self: Self) -> None:
        """Remove the temporary database after closing all connections.

        Run cleanup after the test's asynchronous workers have finished.
        """
        await asyncio.to_thread(self.directory.cleanup)

    async def run_update(
        self: Self, transport: FakeNvd, *, reference_error: bool = False
    ) -> None:
        """Run the complete workflow with external services replaced.

        Args:
            transport: Simulated NVD metadata and data-page provider.
            reference_error: Whether to fail after all NVD pages commit.
        """
        console = Console(file=io.StringIO())
        with (
            patch(
                "db_manager.application.updater._read_api_key",
                return_value="key",
            ),
            patch("db_manager.application.updater.console", console),
            patch("db_manager.infrastructure.nvd.console", console),
            patch(
                "db_manager.infrastructure.nvd.asyncio.sleep", _skip_backoff
            ),
            patch("db_manager.infrastructure.nvd.NVD_CPE_PAGE_SIZE", 2),
            patch("db_manager.infrastructure.nvd.NVD_CVE_PAGE_SIZE", 2),
            patch(
                "db_manager.infrastructure.nvd.NVD_MAX_CONCURRENT_REQUESTS", 1
            ),
            patch(
                "db_manager.infrastructure.nvd.get_with_retries", transport.get
            ),
            patch(
                "db_manager.application.updater.update_metasploit",
                AsyncMock(
                    side_effect=(
                        SimulatedInterruptError if reference_error else None
                    )
                ),
            ),
            patch(
                "db_manager.application.updater.update_exploitdb", AsyncMock()
            ),
        ):
            await run_database(self.args)

    async def test_cancellation_preserves_completed_pages(self: Self) -> None:
        """Resume after task cancellation, as caused by pressing Ctrl-C.

        Suspend a later request only after the first page is durable.
        """
        transport = FakeNvd()
        transport.pause_endpoint = "cpes"
        update = asyncio.create_task(self.run_update(transport))
        try:
            await asyncio.wait_for(transport.paused.wait(), timeout=5)
        finally:
            update.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await update
        transport.pause_endpoint = None
        transport.page_requests.clear()
        await self.run_update(transport)
        self.assertNotIn(("cpes", 0), transport.page_requests)
        self.assertIn(("cpes", 2), transport.page_requests)

    async def test_reference_failure_does_not_redownload_nvd(
        self: Self,
    ) -> None:
        """Keep all NVD checkpoints until external references succeed.

        Restarting during the reference stage must skip every NVD data page.
        """
        transport = FakeNvd()
        with self.assertRaises(SimulatedInterruptError):
            await self.run_update(transport, reference_error=True)
        transport.page_requests.clear()
        await self.run_update(transport)
        self.assertEqual(transport.page_requests, [])
        async with Database(self.path) as database:
            self.assertIsNone(await database.pending_nvd_sync())

    async def test_incremental_resume_keeps_original_window(
        self: Self,
    ) -> None:
        """Reuse the original last-modified window after an interruption.

        Later changes remain covered by the next incremental update because
        the successful timestamp stays at the original run's cutoff.
        """
        start = "2026-10-01T00:00:00.000Z"
        cutoff = "2026-10-02T00:00:00.000Z"
        async with Database(self.path) as database:
            await database.update_metadata(start)
        transport = FakeNvd(fail_endpoint="cves")
        with (
            patch("db_manager.infrastructure.nvd.now", return_value=cutoff),
            self.assertRaises(ExceptionGroup),
        ):
            await self.run_update(transport)
        transport.fail_endpoint = None
        transport.urls.clear()
        with patch(
            "db_manager.infrastructure.nvd.now",
            return_value="2026-10-08T00:00:00.000Z",
        ):
            await self.run_update(transport)
        for url in transport.urls:
            parameters = parse_qs(urlsplit(url).query)
            self.assertEqual(parameters["lastModStartDate"], [start])
            self.assertEqual(parameters["lastModEndDate"], [cutoff])
        async with Database(self.path) as database:
            self.assertEqual(await database.cached_metadata(), cutoff)

    async def test_resume_skips_only_committed_pages(self: Self) -> None:
        """Resume either collection and retain the original cutoff.

        Check that completed CPE and CVE pages are never requested again.
        """
        for endpoint in ("cpes", "cves"):
            with self.subTest(endpoint=endpoint):
                transport = FakeNvd(fail_endpoint=endpoint)
                with self.assertRaises(ExceptionGroup):
                    await self.run_update(transport)
                async with Database(self.path) as database:
                    pending = await database.pending_nvd_sync()
                    self.assertIsNotNone(pending)
                    self.assertIsNone(await database.cached_metadata())
                self.assertIsNotNone(pending)
                if pending is None:
                    self.fail("The interrupted synchronization was not saved")
                transport.fail_endpoint = None
                transport.page_requests.clear()
                await self.run_update(transport)
                self.assertNotIn(("cpes", 0), transport.page_requests)
                if endpoint == "cves":
                    self.assertFalse(
                        any(
                            name == "cpes"
                            for name, _ in transport.page_requests
                        )
                    )
                    self.assertNotIn(("cves", 0), transport.page_requests)
                async with Database(self.path) as database:
                    self.assertEqual(
                        await database.cached_metadata(), pending.sync_time
                    )
                    self.assertIsNone(await database.pending_nvd_sync())
                    self.assertEqual(
                        await database.session.scalar(
                            select(func.count()).select_from(CveModel)
                        ),
                        4,
                    )
                    self.assertEqual(
                        await database.session.scalar(
                            select(func.count()).select_from(ProductModel)
                        ),
                        6,
                    )
                    self.assertEqual(
                        await database.session.scalar(
                            select(func.count()).select_from(NvdPageModel)
                        ),
                        0,
                    )
                # A separate file prevents the second subtest being an
                # incremental update of the first scenario's successful run.
                self.path = Path(self.directory.name) / "second.db"
                self.args = DatabaseArguments(
                    database=self.path, skip_scrape=True
                )

    async def test_invalid_pages_have_no_checkpoint(self: Self) -> None:
        """Reject wrong offsets and incomplete successful HTTP responses.

        An HTTP 200 alone must never make a page eligible for skipping.
        """
        for invalid_offset in (True, False):
            with self.subTest(invalid_offset=invalid_offset):
                transport = FakeNvd()
                transport.invalid_page = invalid_offset
                transport.short_page = not invalid_offset
                with self.assertRaises(ExceptionGroup):
                    await self.run_update(transport)
                async with Database(self.path) as database:
                    self.assertEqual(
                        await database.session.scalar(
                            select(func.count()).select_from(NvdPageModel)
                        ),
                        0,
                    )
                    self.assertEqual(
                        await database.session.scalar(
                            select(func.count()).select_from(ProductModel)
                        ),
                        0,
                    )

    async def test_short_page_is_retried_until_complete(self: Self) -> None:
        """Accept a page once a retry returns its full record count.

        The truncated first response must not be queued or checkpointed,
        and the completed retry must make the page skippable on resume.
        """
        transport = FakeNvd()
        transport.short_page_attempts = 1
        with self.assertRaises(SimulatedInterruptError):
            await self.run_update(transport, reference_error=True)
        first = transport.page_requests[0]
        self.assertEqual(transport.page_requests.count(first), 2)
        transport.page_requests.clear()
        await self.run_update(transport)
        self.assertEqual(transport.page_requests, [])

    async def test_persistent_short_page_fails_without_checkpoint(
        self: Self,
    ) -> None:
        """Give up after the retry budget and keep no checkpoint.

        The failing page must be requested MAX_HTTP_RETRIES + 1 times.
        """
        transport = FakeNvd()
        transport.short_page = True
        with self.assertRaises(ExceptionGroup):
            await self.run_update(transport)
        first = transport.page_requests[0]
        self.assertEqual(
            transport.page_requests.count(first), MAX_HTTP_RETRIES + 1
        )
        async with Database(self.path) as database:
            self.assertEqual(
                await database.session.scalar(
                    select(func.count()).select_from(NvdPageModel)
                ),
                0,
            )

    async def test_confirmed_short_last_page_is_accepted(self: Self) -> None:
        """Accept an empty final page confirmed by resultsPerPage.

        The announced total exceeds the real records, so the page at offset
        six is empty. It is requested MAX_HTTP_RETRIES + 1 times before being
        accepted, and it is never checkpointed: a resumed run requests exactly
        that page, with the same retry budget, and no other, and yields the
        same rows as a clean run.
        """
        await self.run_update(FakeNvd())
        async with Database(self.path) as database:
            expected = (
                await database.session.scalar(
                    select(func.count()).select_from(ProductModel)
                ),
                await database.session.scalar(
                    select(func.count()).select_from(CveModel)
                ),
            )
        self.path = Path(self.directory.name) / "second.db"
        self.args = DatabaseArguments(database=self.path, skip_scrape=True)
        async with Database(self.path) as database:
            await database.setup()
        transport = FakeNvd()
        transport.overcount_total = 2
        with self.assertRaises(SimulatedInterruptError):
            await self.run_update(transport, reference_error=True)
        self.assertEqual(
            transport.page_requests.count(("cpes", 6)),
            MAX_HTTP_RETRIES + 1,
        )
        other_pages = [
            page for page in transport.page_requests if page != ("cpes", 6)
        ]
        self.assertEqual(len(set(other_pages)), len(other_pages))
        async with Database(self.path) as database:
            starts = (
                await database.session.scalars(
                    select(NvdPageModel.start_index)
                )
            ).all()
        self.assertNotIn(6, starts)
        transport.page_requests.clear()
        await self.run_update(transport)
        self.assertEqual(
            transport.page_requests,
            [("cpes", 6)] * (MAX_HTTP_RETRIES + 1),
        )
        async with Database(self.path) as database:
            actual = (
                await database.session.scalar(
                    select(func.count()).select_from(ProductModel)
                ),
                await database.session.scalar(
                    select(func.count()).select_from(CveModel)
                ),
            )
            self.assertEqual(actual, expected)
            self.assertIsNone(await database.pending_nvd_sync())

    async def test_confirmed_short_interior_page_fails(self: Self) -> None:
        """Reject a confirmed short page that is not the final page.

        The cpes page at offset two returns one record while resultsPerPage
        confirms that size. Only the final page may be short, so the page is
        retried until the budget is exhausted and never checkpointed.
        """
        transport = FakeNvd()
        transport.confirmed_short_interior = True
        with self.assertRaises(ExceptionGroup):
            await self.run_update(transport)
        self.assertEqual(
            transport.page_requests.count(("cpes", 2)),
            MAX_HTTP_RETRIES + 1,
        )
        async with Database(self.path) as database:
            starts = (
                await database.session.scalars(
                    select(NvdPageModel.start_index)
                )
            ).all()
        self.assertNotIn(2, starts)

    async def test_short_page_retry_matches_clean_run_rows(
        self: Self,
    ) -> None:
        """Match clean-run row counts after several short-page retries.

        Retried pages must neither duplicate products nor lose records.
        """
        await self.run_update(FakeNvd())
        async with Database(self.path) as database:
            expected = (
                await database.session.scalar(
                    select(func.count()).select_from(ProductModel)
                ),
                await database.session.scalar(
                    select(func.count()).select_from(CveModel)
                ),
                await database.session.scalar(
                    select(func.count()).select_from(NvdPageModel)
                ),
            )
        self.path = Path(self.directory.name) / "second.db"
        self.args = DatabaseArguments(database=self.path, skip_scrape=True)
        async with Database(self.path) as database:
            await database.setup()
        transport = FakeNvd()
        transport.short_page_attempts = 2
        await self.run_update(transport)
        async with Database(self.path) as database:
            actual = (
                await database.session.scalar(
                    select(func.count()).select_from(ProductModel)
                ),
                await database.session.scalar(
                    select(func.count()).select_from(CveModel)
                ),
                await database.session.scalar(
                    select(func.count()).select_from(NvdPageModel)
                ),
            )
            self.assertEqual(actual, expected)
            identity = (
                ProductModel.vendor,
                ProductModel.product,
                ProductModel.version,
                ProductModel.version_update,
            )
            duplicates = (
                await database.session.execute(
                    select(*identity, func.count())
                    .group_by(*identity)
                    .having(func.count() > 1)
                )
            ).all()
            self.assertEqual(duplicates, [])

    async def test_confirmed_short_final_page_recovers_on_retry(
        self: Self,
    ) -> None:
        """Accept the final cpes page once a retry returns it complete.

        The first response for offset four is confirmed short with a single
        record. The retry returns the full page, which is checkpointed. Rows
        must match a clean run.
        """
        await self.run_update(FakeNvd())
        async with Database(self.path) as database:
            expected = (
                await database.session.scalar(
                    select(func.count()).select_from(ProductModel)
                ),
                await database.session.scalar(
                    select(func.count()).select_from(CveModel)
                ),
            )
        self.path = Path(self.directory.name) / "second.db"
        self.args = DatabaseArguments(database=self.path, skip_scrape=True)
        async with Database(self.path) as database:
            await database.setup()
        transport = FakeNvd()
        transport.confirmed_truncated_attempts = 1
        with self.assertRaises(SimulatedInterruptError):
            await self.run_update(transport, reference_error=True)
        self.assertEqual(transport.page_requests.count(("cpes", 4)), 2)
        async with Database(self.path) as database:
            starts = (
                await database.session.scalars(
                    select(NvdPageModel.start_index)
                )
            ).all()
        self.assertIn(4, starts)
        transport.page_requests.clear()
        await self.run_update(transport)
        self.assertNotIn(("cpes", 4), transport.page_requests)
        async with Database(self.path) as database:
            actual = (
                await database.session.scalar(
                    select(func.count()).select_from(ProductModel)
                ),
                await database.session.scalar(
                    select(func.count()).select_from(CveModel)
                ),
            )
            self.assertEqual(actual, expected)

    async def test_page_failure_rolls_back_data_and_checkpoint(
        self: Self,
    ) -> None:
        """Roll back the entire page if an association cannot be written.

        The preceding CVE insert must not survive the failed transaction.
        """
        async with Database(self.path) as database:
            await database.prepare_nvd_collection(
                "query", 2, 2, incremental=False
            )
        queue: asyncio.Queue[WorkerCommand] = asyncio.Queue()
        await queue.put(
            NvdPageBatch(
                collection="query",
                start_index=0,
                commands=[
                    CveRecord(
                        cve_id="CVE-2026-1000",
                        cvss_v2=None,
                        cvss_v3=None,
                        cvss_v4=None,
                        published=2026,
                    ),
                    AffectedRecord(
                        cve_id="CVE-2026-1000",
                        identity=("a", "absent", "product", "1", "*"),
                    ),
                ],
            )
        )
        with self.assertRaises(LookupError):
            await populate_database_worker(self.path, queue)
        async with Database(self.path) as database:
            self.assertEqual(
                await database.session.scalar(
                    select(func.count()).select_from(CveModel)
                ),
                0,
            )
            self.assertEqual(
                await database.session.scalar(
                    select(func.count()).select_from(NvdPageModel)
                ),
                0,
            )

    async def test_writer_failure_does_not_hang_download(self: Self) -> None:
        """Surface writer errors while producers await durable completion.

        A failed consumer must not leave page tasks waiting indefinitely.
        """
        transport = FakeNvd()
        with (
            patch(
                "db_manager.infrastructure.writer.flush_database_commands",
                AsyncMock(side_effect=SimulatedInterruptError),
            ),
            self.assertRaises(SimulatedInterruptError),
        ):
            await asyncio.wait_for(self.run_update(transport), timeout=5)
        async with Database(self.path) as database:
            self.assertIsNotNone(await database.pending_nvd_sync())
            self.assertEqual(
                await database.session.scalar(
                    select(func.count()).select_from(NvdPageModel)
                ),
                0,
            )

    async def test_growth_replays_holes_and_partial_tail(self: Self) -> None:
        """Retain only a full contiguous prefix when a catalogue grows.

        Later pages and a previously partial final page must be downloaded.
        """
        async with Database(self.path) as database:
            await database.prepare_nvd_collection(
                "query", 7, 2, incremental=False
            )
            for index in (0, 2, 6):
                await database.mark_nvd_page("query", index)
        async with Database(self.path) as database:
            completed = await database.prepare_nvd_collection(
                "query", 9, 2, incremental=False
            )
            self.assertEqual(completed, {0, 2})
        async with Database(self.path) as database:
            await database.prepare_nvd_collection(
                "tail", 3, 2, incremental=False
            )
            for index in (0, 2):
                await database.mark_nvd_page("tail", index)
        async with Database(self.path) as database:
            self.assertEqual(
                await database.prepare_nvd_collection(
                    "tail", 4, 2, incremental=False
                ),
                {0},
            )

    async def test_shrinking_or_changed_filtered_query_restarts(
        self: Self,
    ) -> None:
        """Invalidate offsets if records can have moved before them.

        Full-catalog shrinkage and changed last-modified membership both
        require fetching that collection again rather than skipping pages.
        """
        for incremental, total in ((False, 3), (True, 5)):
            with self.subTest(incremental=incremental):
                collection = str(incremental)
                async with Database(self.path) as database:
                    await database.prepare_nvd_collection(
                        collection, 4, 2, incremental=incremental
                    )
                    await database.mark_nvd_page(collection, 0)
                async with Database(self.path) as database:
                    completed = await database.prepare_nvd_collection(
                        collection, total, 2, incremental=incremental
                    )
                    self.assertEqual(completed, set())

    async def affected_products(
        self: Self, cve_id: str
    ) -> list[tuple[str | None, str | None]]:
        """Return the vendor and product pairs affected by a CVE.

        Args:
            cve_id: CVE identifier whose affected products are queried.

        Returns:
            Vendor and product name pairs linked to the CVE.
        """
        async with Database(self.path) as database:
            rows = await database.session.execute(
                select(ProductModel.vendor, ProductModel.product)
                .join(
                    AffectedModel,
                    AffectedModel.product_id == ProductModel.product_id,
                )
                .where(AffectedModel.cve_id == cve_id)
            )
            return [(vendor, product) for vendor, product in rows]

    async def test_resumed_full_build_imports_valid_configurations(
        self: Self,
    ) -> None:
        """Import the valid configuration of a malformed CVE after resuming.

        The malformed CVE lies after the interrupted page, so the resumed
        build must fetch it and keep the affected product of its valid
        configuration.
        """
        self.path = Path(self.directory.name) / "fresh.db"
        self.args = DatabaseArguments(database=self.path, skip_scrape=True)
        transport = FakeNvd(fail_endpoint="cves")
        transport.malformed_configuration_cve = True
        with self.assertRaises(ExceptionGroup):
            await self.run_update(transport)
        async with Database(self.path) as database:
            pending = await database.pending_nvd_sync()
        self.assertIsNotNone(pending)
        if pending is None:
            self.fail("The interrupted synchronization was not saved")
        self.assertTrue(pending.populate)
        transport.fail_endpoint = None
        transport.page_requests.clear()
        await self.run_update(transport)
        self.assertIn(("cves", _MALFORMED_CVE_OFFSET), transport.page_requests)
        self.assertIn(
            ("vendor", "product"),
            await self.affected_products(_MALFORMED_CVE_ID),
        )

    async def test_resumed_incremental_update_skips_malformed_cve(
        self: Self,
    ) -> None:
        """Keep the previous match of a malformed CVE on incremental resume.

        The base is a completed full build containing the CVE. The resumed
        incremental run must not drop the match it already had.
        """
        self.path = Path(self.directory.name) / "fresh.db"
        self.args = DatabaseArguments(database=self.path, skip_scrape=True)
        transport = FakeNvd()
        transport.malformed_configuration_cve = True
        with patch(
            "db_manager.infrastructure.nvd.now",
            return_value="2026-10-02T00:00:00.000Z",
        ):
            await self.run_update(transport)
        self.assertIn(
            ("vendor", "product"),
            await self.affected_products(_MALFORMED_CVE_ID),
        )
        transport.fail_endpoint = "cves"
        with (
            patch(
                "db_manager.infrastructure.nvd.now",
                return_value="2026-10-08T00:00:00.000Z",
            ),
            self.assertRaises(ExceptionGroup),
        ):
            await self.run_update(transport)
        async with Database(self.path) as database:
            pending = await database.pending_nvd_sync()
        self.assertIsNotNone(pending)
        if pending is None:
            self.fail("The interrupted synchronization was not saved")
        self.assertFalse(pending.populate)
        transport.fail_endpoint = None
        with patch(
            "db_manager.infrastructure.nvd.now",
            return_value="2026-10-08T00:00:00.000Z",
        ):
            await self.run_update(transport)
        self.assertIn(
            ("vendor", "product"),
            await self.affected_products(_MALFORMED_CVE_ID),
        )

    async def test_sync_state_without_populate_defaults_to_false(
        self: Self,
    ) -> None:
        """Parse a legacy saved synchronization as an incremental one.

        Checkpoints written before the populate flag existed omit it.
        """
        legacy = NvdSyncState.model_validate_json(
            '{"sync_time": "2026-10-02T00:00:00.000Z", "queries": ["q"]}'
        )
        self.assertFalse(legacy.populate)
