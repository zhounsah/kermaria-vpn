"""Isolate iperf 3.22 result delivery on Windows loopback at bounded TCP load."""

import argparse
import asyncio
from hashlib import file_digest
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
from time import monotonic


# iperf 3.22, src/iperf_api.h and iperf_server_api.c.
EXCHANGE_RESULTS = b"\x0d"
EXE_SHA256 = "bcafba4aff825fa94685b6b3d049f8b1338c69e6dc1d06e6a00ac046191e4999"
DLL_SHA256 = "d66788fce4ef1ce787fc1a83f2dd1e063e58bbf0d48ad93164ee195a983c035e"
HOST = "127.0.0.1"
STREAMS = 4
SHORT_RESULT = re.compile(rb"offered length - expected (\d+) bytes but received (\d+); errno=(\d+)")


def verify_binary(path, expected):
    with path.open("rb") as stream:
        if file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError(f"{path.name}: unexpected digest")


async def connect_to_peer(port, peer):
    deadline = monotonic() + 5
    while True:
        try:
            return await asyncio.open_connection(HOST, port)
        except ConnectionRefusedError:
            if peer.returncode is not None or monotonic() >= deadline:
                raise
            await asyncio.sleep(0.05)


async def copy_stream(source, target):
    while chunk := await source.read(65536):
        target.write(chunk)
        await target.drain()
    if not target.is_closing():
        target.write_eof()


async def copy_result(source, target, delay, record):
    while (state := await source.readexactly(1)) != EXCHANGE_RESULTS:
        target.write(state)
        await target.drain()
    target.write(state)
    await target.drain()
    header = await source.readexactly(4)
    length, = struct.unpack("!I", header)
    if not 1 < length <= 262144:
        raise ValueError("Unexpected result length in iperf loopback fixture")
    body = await source.readexactly(length)
    result = json.loads(body)
    # Retain counts, not result bodies or stream tuples.
    record["peerControlBytes"] = length
    record["peerStreamBytes"] = sum(stream["bytes"] for stream in result["streams"])
    record["peerOutputIncluded"] = "server_output_json" in result or "server_output_text" in result
    record["prefixBytes"] = min(1460, length - 1) if delay else length
    target.write(header + body[:record["prefixBytes"]])
    await target.drain()
    record["prefixMonotonic"] = monotonic()
    if delay:
        await asyncio.sleep(delay)
        target.write(body[record["prefixBytes"]:])
        await target.drain()
    await copy_stream(source, target)


async def stop_process(process):
    if process is not None and process.returncode is None:
        process.kill()
        await asyncio.wait_for(process.wait(), 5)


async def trial(exe, with_output, delay):
    record = {"requestServerOutput": with_output, "delaySeconds": delay}
    with socket.socket() as reservation:
        reservation.bind((HOST, 0))
        port = reservation.getsockname()[1]
    launch = {
        "cwd": str(exe.parent), "creationflags": subprocess.CREATE_NO_WINDOW,
        "stdin": asyncio.subprocess.DEVNULL,
        "stdout": asyncio.subprocess.PIPE, "stderr": asyncio.subprocess.PIPE,
    }
    peer = await asyncio.create_subprocess_exec(
        str(exe), "-s", "-1", "-4", "-B", HOST, "-p", str(port), "-J", **launch,
    )
    client = None
    relay = None
    connections = []
    errors = []

    async def accept(client_reader, client_writer):
        connection = asyncio.current_task()
        control = not connections
        connections.append(connection)
        peer_writer = None
        pumps = []
        try:
            peer_reader, peer_writer = await connect_to_peer(port, peer)
            pumps.append(asyncio.create_task(copy_stream(client_reader, peer_writer)))
            outbound = copy_result(peer_reader, client_writer, delay, record) if control else \
                copy_stream(peer_reader, client_writer)
            pumps.append(asyncio.create_task(outbound))
            await asyncio.gather(*pumps)
        except OSError as error:
            errors.append(type(error).__name__)
        finally:
            for pump in pumps:
                pump.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
            for writer in (client_writer, peer_writer):
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass

    try:
        relay = await asyncio.start_server(accept, HOST, 0)
        relay_port = relay.sockets[0].getsockname()[1]
        options = ["-c", HOST, "-4", "-B", HOST, "-p", str(relay_port), "-R", "-P", str(STREAMS),
                   "-b", "3M", "-t", "3", "-J"]
        if with_output:
            options.append("--get-server-output")
        client = await asyncio.create_subprocess_exec(str(exe), *options, **launch)
        stdout, stderr = await asyncio.wait_for(client.communicate(), 25)
        finished = monotonic()
        result = json.loads(stdout)
        short_read = SHORT_RESULT.search(stderr)
        record["clientExitCode"] = client.returncode
        record["clientResultError"] = "unable to receive results" in result.get("error", "").lower()
        record["clientReceiverBytes"] = result.get("end", {}).get("sum_received", {}).get("bytes")
        record["shortRead"] = (
            dict(zip(("expectedBytes", "receivedBytes", "errno"), map(int, short_read.groups())))
            if short_read else None
        )
        record["prefixToClientExitSeconds"] = round(finished - record.pop("prefixMonotonic"), 3)
        if (len(connections) != 1 + STREAMS or record["peerOutputIncluded"] != with_output
                or not record["peerStreamBytes"]):
            raise ValueError("Loopback exercise did not reach the expected control exchange")
        if delay < 10:
            if client.returncode or short_read or errors or not record["clientReceiverBytes"]:
                raise ValueError("Complete loopback result did not validate")
        elif (not client.returncode or not record["clientResultError"] or not record["shortRead"]
              or record["shortRead"]["expectedBytes"] != record["peerControlBytes"]
              or record["shortRead"]["receivedBytes"] != record["prefixBytes"]):
            raise ValueError("The delayed loopback result did not produce the expected short read")
        return record
    finally:
        if relay is not None:
            relay.close()
            await relay.wait_closed()
        for connection in connections:
            connection.cancel()
        outcomes = await asyncio.gather(*connections, return_exceptions=True)
        await stop_process(client)
        await stop_process(peer)
        unexpected = next((error for error in outcomes
                           if isinstance(error, Exception) and not isinstance(error, OSError)), None)
        if unexpected is not None:
            raise unexpected


async def run(exe):
    cases = [(False, 0), (True, 0), (True, 0.25), (True, 12), (False, 12)]
    return [await trial(exe, with_output, delay) for with_output, delay in cases]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iperf", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    exe = args.iperf.resolve(strict=True)
    verify_binary(exe, EXE_SHA256)
    verify_binary(exe.with_name("cygwin1.dll"), DLL_SHA256)
    if args.output.exists():
        parser.error("output already exists")
    cases = asyncio.run(run(exe))
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump({"schema": 1, "scope": "Windows loopback TCP", "streams": STREAMS, "cases": cases},
                  stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
