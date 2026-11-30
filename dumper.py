import os
import logging

import frida

DUMP_SUFFIX = '_dump.data'


def to_int(address):
    # Frida returns range bases as hex strings ("0x7f..."); chunk bases are ints
    if isinstance(address, str):
        return int(address, 0)
    return address


def dump_filename(address):
    # Zero-padded hex so that files sort by address
    return '0x%016x%s' % (to_int(address), DUMP_SUFFIX)


# Read bytes from the target. Returns None if the target refused the read.
# Anything that is not an agent-side read error (session detached, process
# gone, transport failure...) is raised to the caller.
def read_memory(agent, address, size):
    try:
        # Pass the address as a hex string: JS numbers lose precision above 2^53
        data = agent.read_memory(hex(address), size)
    except frida.RPCException as e:
        # First line only: the rest is the agent's JS stack trace
        reason = (str(e).splitlines() or [type(e).__name__])[0]
        logging.debug("Could not read %d bytes at 0x%x: %s", size, address, reason)
        return None
    if data is None:
        logging.debug("Could not read %d bytes at 0x%x: empty read", size, address)
    return data


def write_dump(directory, address, data):
    filename = dump_filename(address)
    with open(os.path.join(directory, filename), 'wb') as f:
        f.write(data)
    return {"file": filename, "base": hex(address), "size": len(data)}


# Dump one memory region, in chunks of at most max_size bytes.
# A chunk that cannot be read in one go is probed page by page on the target
# and every readable run of pages is saved as its own file.
# Returns (files written, number of bytes that could not be read).
def dump_region(agent, base, size, max_size, directory):
    base = to_int(base)
    files = []
    missing = 0
    offset = 0

    while offset < size:
        chunk = min(max_size, size - offset)
        address = base + offset
        data = read_memory(agent, address, chunk)
        if data is not None:
            files.append(write_dump(directory, address, data))
        else:
            recovered = 0
            for run_offset, run_size in agent.readable_runs(hex(address), chunk):
                data = read_memory(agent, address + run_offset, run_size)
                if data is not None:
                    files.append(write_dump(directory, address + run_offset, data))
                    recovered += len(data)
            missing += chunk - recovered
            logging.debug("Recovered %d of %d bytes at 0x%x page by page",
                          recovered, chunk, address)
        offset += chunk

    return files, missing
