import argparse
import bisect
import json
import logging
import os
import re
import sys
import time

import frida

import dumper
import utils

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

MAPS_FILE = "maps.json"
DEFAULT_MAX_SIZE = 20971520
DEFAULT_SPAWN_WAIT = 5.0
SCAN_PREVIEW_BYTES = 64

AGENT_SOURCE = r"""'use strict';

rpc.exports = {
  info() {
    return {
      pid: Process.id,
      arch: Process.arch,
      platform: Process.platform,
      pageSize: Process.pageSize
    };
  },
  enumerateRanges(prot) {
    return Process.enumerateRanges(prot);
  },
  enumerateModules() {
    return Process.enumerateModules().map(m => ({
      name: m.name,
      base: m.base,
      size: m.size,
      path: m.path
    }));
  },
  readMemory(address, size) {
    return ptr(address).readByteArray(size);
  },
  // Probe [address, address + size) one page at a time and return the
  // readable parts as [offset, size] pairs.
  readableRuns(address, size) {
    const base = ptr(address);
    const pageSize = Process.pageSize;
    const runs = [];
    let offset = 0;
    let runStart = -1;
    while (offset < size) {
      const cur = base.add(offset);
      const step = Math.min(pageSize - cur.and(pageSize - 1).toInt32(), size - offset);
      let readable = true;
      try {
        cur.readU8();
      } catch (e) {
        readable = false;
      }
      if (readable && runStart < 0) {
        runStart = offset;
      } else if (!readable && runStart >= 0) {
        runs.push([runStart, offset - runStart]);
        runStart = -1;
      }
      offset += step;
    }
    if (runStart >= 0)
      runs.push([runStart, size - runStart]);
    return runs;
  },
  scan(address, size, pattern) {
    return Memory.scanSync(ptr(address), size, pattern)
        .map(m => ({ address: m.address, size: m.size }));
  },
  preview(address, size) {
    try {
      return ptr(address).readByteArray(size);
    } catch (e) {
      return null;
    }
  }
};
"""


def parse_addr_range(value):
    try:
        start, end = (int(part, 16) for part in value.split('-'))
    except ValueError:
        raise argparse.ArgumentTypeError(
            "expected START-END in hex, e.g. 0x7f0000000000-0x7f0000100000")
    if start >= end:
        raise argparse.ArgumentTypeError("START must be lower than END")
    return start, end


def positive_int(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return number


# Main Menu
def MENU():
    parser = argparse.ArgumentParser(
        prog='fridump',
        formatter_class=argparse.RawDescriptionHelpFormatter)

    parser.add_argument(
        'process',
        help='the process that you will be injecting to: name, PID or app '
             'identifier (with -f: the program or app identifier to spawn)')
    parser.add_argument('-o', '--out', type=str, metavar="dir",
                        help='output directory, created if missing '
                             '(def: \'dump/<process>_<timestamp>\')')

    target = parser.add_argument_group('target')
    target.add_argument('-u', '-U', '--usb', action='store_true',
                        help='device connected over usb')
    target.add_argument('-H', '--host', type=str,
                        help='device connected over IP')
    target.add_argument('-D', '--device', type=str, metavar="ID",
                        help='device with the given ID (see frida-ls-devices)')
    target.add_argument('-f', '--spawn', action='store_true',
                        help='spawn the process instead of attaching to a running one')
    target.add_argument('--wait', type=float, default=DEFAULT_SPAWN_WAIT, metavar="seconds",
                        help='with -f: time to let the process run before dumping (def: %g)'
                             % DEFAULT_SPAWN_WAIT)

    select = parser.add_argument_group('memory selection')
    select.add_argument('-r', '--read-only', action='store_true',
                        help="dump read-only parts of memory. More data, more errors")
    select.add_argument('--module', action='append', metavar="name",
                        help='only memory that belongs to this module (repeatable)')
    select.add_argument('--addr-range', type=parse_addr_range, metavar="START-END",
                        help='only memory inside this address range (hex)')
    select.add_argument('--skip-mapped', action='store_true',
                        help='skip memory that is backed by a file')

    dump = parser.add_argument_group('dump')
    dump.add_argument('-s', '--strings', action='store_true',
                      help='run strings (ASCII and UTF-16) on the dump. Saved in output dir.')
    dump.add_argument('--max-size', type=positive_int, default=DEFAULT_MAX_SIZE, metavar="bytes",
                      help='maximum size of dump file in bytes (def: %d)' % DEFAULT_MAX_SIZE)

    scan = parser.add_argument_group('scan (search on the device instead of dumping)')
    scan.add_argument('--scan', metavar="text",
                      help='search memory for this text, as UTF-8 and as UTF-16')
    scan.add_argument('--scan-hex', metavar="pattern",
                      help='search memory for a Frida hex pattern, e.g. "de ad ?? ef"')

    parser.add_argument('-v', '--verbose', action='store_true', help='verbose')
    return parser.parse_args()


def get_device(arguments):
    if arguments.device is not None:
        return frida.get_device(arguments.device, timeout=5)
    if arguments.usb:
        return frida.get_usb_device(timeout=5)
    if arguments.host is not None:
        return frida.get_device_manager().add_remote_device(arguments.host)
    return frida.get_local_device()


# PID of a running app given its identifier (e.g. Android package name)
def find_app_pid(device, identifier):
    try:
        applications = device.enumerate_applications()
    except Exception as e:
        logging.debug("Could not enumerate applications: %s", e)
        return None
    for application in applications:
        if application.identifier == identifier and application.pid:
            return application.pid
    return None


def attach(device, arguments):
    if arguments.spawn:
        pid = device.spawn(arguments.process)
        print("Spawned %s (PID %d)" % (arguments.process, pid))
        session = device.attach(pid)
        device.resume(pid)
        if arguments.wait > 0:
            print("Waiting %g seconds before dumping..." % arguments.wait)
            time.sleep(arguments.wait)
        return session

    target = utils.normalize_app_name(appName=arguments.process)
    try:
        return device.attach(target)
    except frida.ProcessNotFoundError:
        # Since Frida 15 a process is named after the app's display name, so
        # an app identifier such as "com.example.app" has to be looked up.
        pid = find_app_pid(device, target) if isinstance(target, str) else None
        if pid is None:
            raise
        print("Resolved %s to PID %d" % (target, pid))
        return device.attach(pid)


# Apply the memory selection options and annotate each region with its module
def select_regions(ranges, modules, arguments):
    modules = sorted(
        ({"name": m["name"], "path": m["path"],
          "base": int(m["base"], 16), "size": m["size"]} for m in modules),
        key=lambda m: m["base"])
    module_bases = [m["base"] for m in modules]

    wanted = None
    if arguments.module:
        wanted = {name.lower() for name in arguments.module}
        unknown = wanted - {m["name"].lower() for m in modules}
        if unknown:
            raise ValueError("module not loaded in the process: " + ", ".join(sorted(unknown)))

    regions = []
    for r in ranges:
        base = int(r["base"], 16)
        size = r["size"]

        module = None
        index = bisect.bisect_right(module_bases, base) - 1
        if index >= 0 and base < modules[index]["base"] + modules[index]["size"]:
            module = modules[index]["name"]

        mapped = r.get("file")
        if wanted is not None and (module is None or module.lower() not in wanted):
            continue
        if arguments.skip_mapped and mapped:
            continue
        if arguments.addr_range is not None:
            start = max(base, arguments.addr_range[0])
            end = min(base + size, arguments.addr_range[1])
            if start >= end:
                continue
            base, size = start, end - start

        regions.append({
            "base": base,
            "size": size,
            "protection": r["protection"],
            "module": module,
            "file": {"path": mapped["path"], "offset": mapped["offset"]} if mapped else None,
        })
    return regions


def describe(region):
    if region["module"]:
        return region["module"]
    if region["file"]:
        return region["file"]["path"]
    return "-"


# Search the selected regions on the device, without dumping anything
def run_scan(agent, regions, arguments):
    patterns = []
    if arguments.scan is not None:
        for label, encoding in (("utf-8", "utf-8"), ("utf-16", "utf-16-le")):
            patterns.append((label, arguments.scan.encode(encoding).hex(' ')))
    if arguments.scan_hex is not None:
        patterns.append(("hex", arguments.scan_hex))

    print("Scanning %d regions..." % len(regions))
    matches = 0
    skipped = 0
    for region in regions:
        for label, pattern in patterns:
            try:
                hits = agent.scan(hex(region["base"]), region["size"], pattern)
            except frida.RPCException as e:
                reason = (str(e).splitlines() or [type(e).__name__])[0]
                if "access violation" not in reason:
                    # e.g. a malformed --scan-hex pattern: fails on every region
                    raise ValueError(reason)
                logging.debug("Could not scan 0x%x: %s", region["base"], reason)
                skipped += 1
                break
            for hit in hits:
                address = int(hit["address"], 16)
                size = min(SCAN_PREVIEW_BYTES, region["base"] + region["size"] - address)
                data = agent.preview(hex(address), size) or b''
                print("0x%016x  %-6s  %s  %s  |%s|" % (
                    address, label, region["protection"], describe(region),
                    utils.printable(data, utf16=(label == "utf-16"))))
                matches += 1

    print("%d match(es)." % matches)
    if skipped:
        print("%d region(s) could not be scanned (use -v for details)." % skipped)


def run_dump(agent, regions, info, arguments, directory):
    maps = {
        "process": arguments.process,
        "pid": info["pid"],
        "arch": info["arch"],
        "platform": info["platform"],
        "page_size": info["pageSize"],
        "frida": frida.__version__,
        "started": time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        "protection": 'r--' if arguments.read_only else 'rw-',
        "max_size": arguments.max_size,
        "complete": False,
        "regions": [],
    }
    files = []
    incomplete = 0
    missing_total = 0
    done = 0
    total = len(regions)
    error = None

    print("Starting Memory dump...")
    try:
        for region in regions:
            logging.debug("Base Address: 0x%x", region["base"])
            logging.debug("Size: %d", region["size"])
            dumped, missing = dumper.dump_region(
                agent, region["base"], region["size"], arguments.max_size, directory)
            maps["regions"].append({
                "base": hex(region["base"]),
                "size": region["size"],
                "protection": region["protection"],
                "module": region["module"],
                "file": region["file"],
                "bytes_missing": missing,
                "dumps": dumped,
            })
            files.extend(dumped)
            if missing:
                incomplete += 1
                missing_total += missing
            done += 1
            utils.printProgress(done, total, prefix='Progress:', suffix='Complete', bar=50)
        maps["complete"] = True
    except Exception as e:
        # Not a per-region read error: the session, the target process or the
        # output directory is gone, so every further read would fail the same way.
        error = "%s: %s" % (type(e).__name__, e)
    finally:
        # Written even when the dump is aborted, so a partial dump stays usable
        with open(os.path.join(directory, MAPS_FILE), 'w', encoding='utf-8') as f:
            json.dump(maps, f, indent=1)

    if error is not None:
        print("\nDump aborted after %d of %d regions: %s" % (done, total, error))
        return None

    if incomplete:
        print("%d region(s) only partially dumped, %d bytes unreadable (see %s)."
              % (incomplete, missing_total, MAPS_FILE))
    print("Memory map saved to " + MAPS_FILE)
    return files


def run_strings(files, directory):
    print("Running strings on all files:")
    total = len(files)
    with open(os.path.join(directory, utils.STRINGS_FILE), 'w', encoding='utf-8') as out:
        for done, entry in enumerate(files, 1):
            utils.strings(os.path.join(directory, entry["file"]), int(entry["base"], 16), out)
            utils.printProgress(done, total, prefix='Progress:', suffix='Complete', bar=50)


def on_message(message, data):
    print("[on_message] message:", message, "data:", data)


def main():
    print(logo)
    arguments = MENU()
    logging.basicConfig(format='%(levelname)s:%(message)s',
                        level=logging.DEBUG if arguments.verbose else logging.INFO)

    # Start a new Session
    try:
        device = get_device(arguments)
        session = attach(device, arguments)
    except Exception as e:
        print(str(e))
        return 1

    try:
        script = session.create_script(AGENT_SOURCE)
        script.on("message", on_message)
        script.load()
        agent = script.exports_sync

        info = agent.info()
        regions = select_regions(
            agent.enumerate_ranges('r--' if arguments.read_only else 'rw-'),
            agent.enumerate_modules(), arguments)
        if not regions:
            print("No memory matches the selection.")
            return 1

        if arguments.scan is not None or arguments.scan_hex is not None:
            run_scan(agent, regions, arguments)
            return 0

        # Selecting Output directory
        if arguments.out is not None:
            directory = arguments.out
        else:
            name = re.sub(r'[^\w.\-]', '_', arguments.process)
            directory = os.path.join(os.getcwd(), "dump",
                                     "%s_%s" % (name, time.strftime('%Y%m%d_%H%M%S')))
        os.makedirs(directory, exist_ok=True)
        print("Output directory is set to: " + directory)

        files = run_dump(agent, regions, info, arguments, directory)
        if files is None:
            return 1

        # Run Strings if selected
        if arguments.strings:
            run_strings(files, directory)
        print("Finished!")
        return 0
    except (ValueError, frida.InvalidOperationError, frida.TransportError) as e:
        print(str(e))
        return 1
    finally:
        try:
            session.detach()
        except Exception:
            pass


if __name__ == '__main__':
    sys.exit(main())
