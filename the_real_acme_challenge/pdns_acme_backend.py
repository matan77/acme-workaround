#!/usr/bin/env python3
#
# PowerDNS acme Backend (Pipe) — Protocol v1
#
from csv import reader
import re
import sys
import json
import logging
from logging.handlers import SysLogHandler

# ---------------------------
# CONFIG
# ---------------------------
RECORDS_FILE = "/etc/opt/pdns_acme_records.json"
DEFAULT_TTL = 60
DEBUG = False   # set True for per-query logs

# ---------------------------
# LOGGING SETUP (SYSLOG)
# ---------------------------
logger = logging.getLogger("pdns_acme_backend")
logger.setLevel(logging.DEBUG if DEBUG else logging.INFO)

syslog_handler = SysLogHandler(address="/dev/log")
formatter = logging.Formatter(
    "%(name)s[%(process)d]: %(levelname)s %(message)s"
)
syslog_handler.setFormatter(formatter)
logger.addHandler(syslog_handler)

# Prevent duplicate logs if root logger exists
logger.propagate = False


class Handler:
    """Base class for request handler, you have to implement at least
       do_lookup.
       Please see
       http://doc.powerdns.com/html/remotebackend.html#remotebackend-api
       for information on how to implement anything. All methods get called
       with hash containing the request variables."""

    description = "PowerDNS python pipe backend"

    def __init__(self):
        """Initialize with default values"""
        self.log = []
        """Array of log messages"""
        self.result = False
        """Result of the invocation"""
        self.ttl = 300
        """Default TTL"""
        self.params = {}
        """Any handler parameters you want to store"""

    def record(self, qname, qtype, content, ttl=-1, auth=1):
        """Generate one record"""
        if ttl == -1:
            ttl = self.ttl
        return {'qtype': qtype, 'qname': qname, 'content': content,
                'ttl': ttl, 'auth': auth}

    def do_initialize(self):
        """Default handler for initialization method, stores any parameters
           into attribute params"""
        self.log.append(
            "{1} initialized".format(
                self.description
            )
        )
        self.result = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        pass


class Connector:
    """Connector base class for handling endless loop"""

    def __init__(self, klass):
        # initialize the handler class
        self.handler = klass
        """"Handler class"""

    def mainloop(self, reader, writer, h):
        """Reader/writer and request de/serialization for pipe backend"""
        # initialize
        line = reader.readline()

        m = re.match("^HELO\t([1-4])", line)
        if m is not None:
            # simulate empty initialize
            h.do_initialize()
            writer.write(
                "OK\t{0} initialized\n".format(
                    h.description
                )
            )
            writer.flush()
            self.abi = int(m.group(1))
        else:
            writer.write("FAIL\n")
            writer.flush()
            while True:
                line = reader.readline()
                if line == "":
                    return

        # keep track of last seen SOA for AXFR
        last_soa_name = None

        while True:
            line = reader.readline()
            line = line.strip().split("\t")
            if not line:
                break
            if (len(line) < 2):
                break
            h.log = []
            h.result = False
            method = line[0]
            parms = {}

            if method == "AXFR":
                parms = {"zonename": last_soa_name, "domain_id": int(line[1])}
                method = "do_list"
            elif method == "Q":
                parms = {
                    "qname": line[1],
                    "qclass": line[2],
                    "qtype": line[3],
                    "domain_id": int(line[4]),
                    "zone_id": int(line[4]),
                    "remote": line[5]
                }
                if self.abi > 1:
                    parms["local"] = line[6]
                if self.abi > 2:
                    parms["edns-subnet"] = line[7]
                if (line[3] == "SOA"):
                    last_soa_name = line[1]
                method = "do_lookup"
            else:
                writer.write("FAIL\n")
                writer.flush()
                continue

            if (callable(getattr(h, method, None))):
                getattr(h, method)(**parms)

            if (len(h.log) > 0):
                writer.write("LOG\t{0}\n".format(h.log[0]))

            if not isinstance(h.result, bool):
                for r in h.result:
                    if "scopeMask" not in r:
                        r["scopeMask"] = 0
                    if "domain_id" not in r:
                        r["domain_id"] = int(parms["domain_id"])
                    if (self.abi < 3):
                        writer.write(
                            "DATA\t{0}\t{1}\t{2}\t{3}\t{4}\t{5}\n".format(
                                r["qname"], "IN", r["qtype"], r["ttl"],
                                r["domain_id"], r["content"]
                            )
                        )
                    else:
                        writer.write(
                            "DATA\t{0}\t{1}\t{2}\t{3}\t{4}\t"
                            "{5}\t{6}\t{7}\n".format(
                                r["scopeMask"], r["auth"], r["qname"], "IN",
                                r["qtype"], r["ttl"], r["domain_id"],
                                r["content"]
                            )
                        )
                writer.write("END\n")
            else:
                writer.write("FAIL\n")

            writer.flush()


class PipeConnector(Connector):
    """Pipe Connector"""

    def run(self):
        """Startup pipe connector with stdin/stdout as source/sink"""
        try:
            with self.handler() as h:
                self.mainloop(sys.stdin, sys.stdout, h)
        except (KeyboardInterrupt, SystemExit):
            pass


# ---------------------------
# Json LOADER
# ---------------------------


def load_json_records():
    try:
        with open(RECORDS_FILE, "r") as f:
            data = json.load(f) or {}
        
        if not isinstance(data, dict):
            raise ValueError("JSON root must be a mapping")

        logger.info("Loaded JSON file: %s (%d zones)", RECORDS_FILE, len(data))
        return data

    except Exception as e:
        logger.error("Failed to load JSON: %s", e)
        return {}


# ---------------------------
# BACKEND HANDLER
# ---------------------------
class pdnsAcmeBackend(Handler):
    def do_initialize(self):
        logger.info("Backend initialized")

    def normalize(self, name):
        return name.rstrip(".").lower()

    def find_zone(self, qname):
        qname = self.normalize(qname)
        # longest match first (important for sub-zones)
        for zone in sorted(self.zones.keys(), key=len, reverse=True):
            if qname == zone or qname.endswith("." + zone):
                return zone
        return None

    def do_lookup(self, **args):
        raw = load_json_records()
        self.zones = {self.normalize(k): v for k, v in raw.items()}
        
        qname = self.normalize(args.get("qname"))
        qtype = args.get("qtype")

        self.result = []

        if DEBUG:
            logger.debug("Lookup %s %s", qname, qtype)

        zone_name = self.find_zone(qname)
        if zone_name:
            zone = self.zones.get(zone_name, {})
            if qtype in ("SOA", "ANY"):
                soa = zone.get("soa", {}).get("content")
                if soa:
                    self.result.append(
                        self.record(
                            qname=zone_name + ".",
                            qtype="SOA",
                            content=soa,
                            ttl=DEFAULT_TTL,
                        )
                    )
            if qtype in ("TXT", "ANY"):
                records = zone.get("records", {}).get(qname, [])
                for record in records:
                    self.result.append(
                        self.record(
                            qname=qname + ".",
                            qtype="TXT",
                            content=record,
                            ttl=DEFAULT_TTL,
                        )
                    )
                if DEBUG:
                    logger.debug("Served %d TXT record(s) for %s", len(records), qname)


# ---------------------------
# MAIN
# ---------------------------
if __name__ == "__main__":
    logger.info("Starting PowerDNS JSON backend")
    PipeConnector(pdnsAcmeBackend).run()
