"""
File parsing layer for the Server Log Analyzer.
Responsible for reading and validating input files:
  - .log files: access logs parsed line by line into LogEntry objects.
  - .csv files: Host mapping tables that enrich log entries with hostname and alias data.
Both readers use regular expressions for field extraction and raise custom exceptions.
"""
import re
from .models import LogEntry
from .exceptions import ReadFileException, InvalidIPException, InvalidDateException
from .log import logger
import csv
from .utils import timer
class Loader:
    def __init__(self, logfilename, hostfilename):
        self.filename = logfilename
        self.host_file = hostfilename
    def read_file(self):
        """
        Public entry point - validate the log file extension and yield parsed entries.
        """
        extension_ = re.search(r"\.([^.]+)$", self.filename)
        extension = extension_.group(1).lower()
        try:
            if extension == "log":
                yield from self.__read_log()
            else:
                raise ReadFileException(self.filename)
        except ReadFileException as e:
            logger.error(f"[ALARM] {e}")
        logger.info("Data has been processed")
    @timer
    def __read_host(self):
        """
        Parse the CSV host-mapping file into an IP-keyed dictionary.
        """
        hosts = {}
        logger.info("Processing csv file...")
        try:
            extension_ = re.search(r"\.([^.]+)$", self.host_file)
            extension = extension_.group(1).lower()
            if extension == "csv":
                with open(self.host_file) as f:
                    reader = csv.DictReader(f)
                    for row in reader:
                        hosts[row["client"]] = {
                            "hostname": row["hostname"],
                            "alias_list": row["alias_list"],
                            "address_list": row["address_list"],
                        }
                    logger.info("csv file has been processed")
                    return hosts
            else:
                raise ReadFileException(self.filename)
        except (ReadFileException, FileNotFoundError) as e:
            logger.error(f"[ALARM] {e}")
    def __read_log(self):
        """
        Parse the .log file line by line and yield a LogEntry for each valid line.
        """
        logger.info("Processing log file...")
        ip_pattern = r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)\b"
        date_pattern = r"\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} \+\d{4})\]"
        request_pattern = r'"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (.+?) HTTP/\d\.\d"'
        status_pattern = r'" (\d{3}) '
        size_pattern = r'" \d{3} (\d+)'
        ua_pattern = r'"([^"]*)"[^"]*$'
        hosts = self.__read_host()
        with open(self.filename) as f:
            for l in f:
                ip_search = re.search(ip_pattern, l)
                date_search = re.search(date_pattern, l)
                request_search = re.search(request_pattern, l)
                status_search = re.search(status_pattern, l)
                size_search = re.search(size_pattern, l)
                ua_search = re.search(ua_pattern, l)
                try:
                    if not ip_search:
                        raise InvalidIPException(l)
                    if not date_search:
                        raise InvalidDateException(l)
                    host = hosts.get(ip_search.group(0), {})
                    yield LogEntry(
                            ip=ip_search.group(0),
                            date=date_search.group(1),
                            method=request_search.group(1) if request_search else None,
                            path=request_search.group(2) if request_search else None,
                            status=int(status_search.group(1)) if status_search else None,
                            size=int(size_search.group(1)) if size_search else 0,
                            user_agent=ua_search.group(1) if ua_search else None,
                            hostname=host.get("hostname"),
                            alias_list=host.get("alias_list"),
                            address_list=host.get("address_list")
                        )
                except (InvalidIPException,InvalidDateException) as e:
                    logger.error(f"[ALARM] {e}")