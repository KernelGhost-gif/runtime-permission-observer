"""SQLite event insertion microbenchmark; no production data is touched."""
import sys, tempfile, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rpo.model import Event
from rpo.store import EventStore

count = 20_000
with tempfile.TemporaryDirectory() as td:
    events = [Event.now(pid=100+i%2000, operation="process.observed", collector="benchmark",
                        confidence="low", details={"sequence":i}) for i in range(count)]
    start = time.perf_counter()
    with EventStore(Path(td)/"bench.sqlite3") as store:
        store.add_many(events)
        elapsed = time.perf_counter() - start
        print(f"events={count} seconds={elapsed:.3f} events_per_second={count/elapsed:.0f}")
