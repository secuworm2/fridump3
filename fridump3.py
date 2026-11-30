import textwrap
import frida
import os
import sys
import frida.core
import dumper
import utils
import argparse
import logging

logo = r"""
        ______    _     _
        |  ___|  (_)   | |
        | |_ _ __ _  __| |_   _ _ __ ___  _ __
        |  _| '__| |/ _` | | | | '_ ` _ \| '_ \
        | | | |  | | (_| | |_| | | | | | | |_) |
        \_| |_|  |_|\__,_|\__,_|_| |_| |_| .__/
                                         | |
                                         |_|
        """


# Main Menu
def MENU():
    parser = argparse.ArgumentParser(
        prog='fridump',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=textwrap.dedent(""))

    parser.add_argument(
        'process', help='the process that you will be injecting to')
    parser.add_argument('-o', '--out', type=str, help='provide full output directory path. (def: \'dump\')',
                        metavar="dir")
    parser.add_argument('-u', '--usb', action='store_true',
                        help='device connected over usb')
    parser.add_argument('-H', '--host', type=str,
                        help='device connected over IP')
    parser.add_argument('-v', '--verbose', action='store_true', help='verbose')
    parser.add_argument('-r', '--read-only', action='store_true',
                        help="dump read-only parts of memory. More data, more errors")
    parser.add_argument('-s', '--strings', action='store_true',
                        help='run strings on all dump files. Saved in output dir.')
    parser.add_argument('--max-size', type=int, help='maximum size of dump file in bytes (def: 20971520)',
                        metavar="bytes")
    args = parser.parse_args()
    return args


print(logo)

arguments = MENU()

# Define Configurations
APP_NAME = utils.normalize_app_name(appName=arguments.process)
DIRECTORY = ""
USB = arguments.usb
NETWORK=False
DEBUG_LEVEL = logging.INFO
STRINGS = arguments.strings
MAX_SIZE = 20971520
PERMS = 'rw-'

if arguments.host is not None:
  NETWORK=True
  IP=arguments.host

if arguments.read_only:
    PERMS = 'r--'

if arguments.verbose:
    DEBUG_LEVEL = logging.DEBUG
logging.basicConfig(format='%(levelname)s:%(message)s', level=DEBUG_LEVEL)


# Start a new Session
session = None
try:
    if USB:
        session = frida.get_usb_device().attach(APP_NAME)
    elif NETWORK:
        session = frida.get_device_manager().add_remote_device(IP).attach(APP_NAME)
    else:
        session = frida.attach(APP_NAME)
except Exception as e:
    print(str(e))
    sys.exit(1)


# Selecting Output directory
if arguments.out is not None:
    DIRECTORY = arguments.out
    if os.path.isdir(DIRECTORY):
        print("Output directory is set to: " + DIRECTORY)
    else:
        print("The selected output directory does not exist!")
        sys.exit(1)

else:
    print("Current Directory: " + str(os.getcwd()))
    DIRECTORY = os.path.join(os.getcwd(), "dump")
    print("Output directory is set to: " + DIRECTORY)
    if not os.path.exists(DIRECTORY):
        print("Creating directory...")
        os.makedirs(DIRECTORY)

print("Starting Memory dump...")

def on_message(message, data):
    print("[on_message] message:", message, "data:", data)


script = session.create_script("""'use strict';

rpc.exports = {
  enumerateRanges: function (prot) {
    return Process.enumerateRanges(prot);
  },
  readMemory: function (address, size) {
    return ptr(address).readByteArray(size);
  }
};
""")
script.on("message", on_message)
script.load()

agent = script.exports_sync
ranges = agent.enumerate_ranges(PERMS)

if arguments.max_size is not None:
    MAX_SIZE = arguments.max_size

i = 0
l = len(ranges)
failed = 0

# Performing the memory dump
try:
    for region in ranges:
        logging.debug("Base Address: " + str(region["base"]))
        logging.debug("")
        logging.debug("Size: " + str(region["size"]))
        if region["size"] > MAX_SIZE:
            logging.debug("Too big, splitting the dump into chunks")
            failed += dumper.splitter(
                agent, region["base"], region["size"], MAX_SIZE, DIRECTORY)
        elif not dumper.dump_to_file(
                agent, region["base"], region["size"], DIRECTORY):
            failed += 1
        i += 1
        utils.printProgress(i, l, prefix='Progress:', suffix='Complete', bar=50)
except Exception as e:
    # Not a per-region read error: the session, the target process or the
    # output directory is gone, so every further read would fail the same way.
    print("\nDump aborted after %d of %d regions: %s: %s" %
          (i, l, type(e).__name__, e))
    sys.exit(1)

if failed:
    print("%d region(s)/chunk(s) could not be read (see warnings above)." % failed)

# Run Strings if selected

if STRINGS:
    # Start from an empty strings.txt and only scan dump files, so that a
    # re-run neither duplicates results nor scans strings.txt itself.
    open(os.path.join(DIRECTORY, utils.STRINGS_FILE), "w").close()
    files = sorted(f for f in os.listdir(DIRECTORY)
                   if f.endswith(dumper.DUMP_SUFFIX))
    i = 0
    l = len(files)
    print("Running strings on all files:")
    for f1 in files:
        utils.strings(f1, DIRECTORY)
        i += 1
        utils.printProgress(i, l, prefix='Progress:',
                            suffix='Complete', bar=50)
print("Finished!")
#raw_input('Press Enter to exit...')
