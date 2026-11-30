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


# Reading bytes from session and saving it to a file.
# Returns True if the region was saved, False if the target refused the read.
# Anything that is not an agent-side read error (session detached, process
# gone, transport failure, disk error...) is raised to the caller.
def dump_to_file(agent, base, size, directory):
        address = to_int(base)
        try:
                # Pass the address as a hex string: JS numbers lose precision above 2^53
                dump = agent.read_memory(hex(address), size)
        except frida.RPCException as e:
                # First line only: the rest is the agent's JS stack trace
                reason = (str(e).splitlines() or [type(e).__name__])[0]
                logging.warning("Could not read %d bytes at 0x%x: %s", size, address, reason)
                return False
        if dump is None:
                logging.warning("Could not read %d bytes at 0x%x: empty read", size, address)
                return False
        with open(os.path.join(directory, dump_filename(address)), 'wb') as f:
                f.write(dump)
        return True


# Read bytes that are bigger than the max_size value, split them into chunks and save them to a file.
# Returns the number of chunks that could not be read.
def splitter(agent, base, size, max_size, directory):
        times = size // max_size
        diff = size % max_size
        logging.debug("Number of chunks:" + str(times + (1 if diff else 0)))
        cur_base = to_int(base)
        failed = 0

        for _ in range(times):
                if not dump_to_file(agent, cur_base, max_size, directory):
                        failed += 1
                cur_base = cur_base + max_size

        if diff != 0:
                if not dump_to_file(agent, cur_base, diff, directory):
                        failed += 1
        return failed
