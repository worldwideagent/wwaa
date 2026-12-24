"""One background task of a node, when more than one caller waits for it."""

import asyncio

from wwaa.mesh.working import _Task


def _once(seen, wait):
    async def run():
        seen.append("began")
        await wait.wait()
        seen.append("ended")
    return run


def test_two_turns_of_one_task_wait_for_the_same_work():
    async def play():
        seen, wait = [], asyncio.Event()
        task = _Task(_once(seen, wait))
        turns = [asyncio.ensure_future(task.turn(1000)) for _ in range(2)]
        await asyncio.sleep(0)
        wait.set()
        await asyncio.gather(*turns)
        assert seen == ["began", "ended"] and not task.unfinished
        await task.turn(1000)
        assert seen == ["began", "ended"] * 2 and not task.unfinished
    asyncio.run(play())


def test_a_stop_ends_a_turn_that_waits():
    async def play():
        seen, wait = [], asyncio.Event()
        task = _Task(_once(seen, wait))
        turn = asyncio.ensure_future(task.turn(1000))
        while not seen:
            await asyncio.sleep(0)
        await task.stop()
        await turn
        assert seen == ["began"] and not task.unfinished
    asyncio.run(play())
