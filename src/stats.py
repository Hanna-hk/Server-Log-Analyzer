"""
stats.py - to calculate and generate statistics from server log entries,
processes a collection of log entry objects to extract metrics
such as traffic flow, error rates, bot activity, and potential security
threats. It can also export these metrics to a JSON file.
"""
from datetime import datetime
import json
from .log import logger
import os
from .utils import timer, cache_result
class Statistics:
    def __init__(self, logEntries, filenameOfStats):
        self.filenameOfStats = filenameOfStats
        self.logEntries = [entry for entry in logEntries]

    @cache_result
    def calculateByMethods(self):
        unique_methods = {e.method or "unknown" for e in self.logEntries}
        return {method: sum(1 for e in self.logEntries if (e.method or "unknown") == method)
                for method in unique_methods}

    @cache_result
    def totalNumberOfRequests(self):
        return len(self.logEntries)

    def _count_by_condition(self, condition):
        return sum(1 for entry in self.logEntries if condition(entry))
    def requestsPerHourMean(self):
        parse = lambda e: datetime.strptime(e.date, "%d/%b/%Y:%H:%M:%S %z")
        min_date = min(self.logEntries, key=parse)
        max_date = max(self.logEntries, key=parse)
        duration_hours = (parse(max_date) - parse(min_date)).total_seconds() / 3600
        return round(len(self.logEntries) / duration_hours,3) if duration_hours > 0 else 0

    @cache_result
    def totalTrafficInKB(self):
        return round(sum(e.size for e in self.logEntries) / 1024,3)

    def avgRequestSize(self):
        return round(self.totalTrafficInKB()/self.totalNumberOfRequests(),3)
    def trafficPerHour(self):
        hours = {}
        for e in self.logEntries:
            hour = e.date[12:14]
            hours[hour] = hours.get(hour, 0) + 1
        return hours
    def peakTrafficHour(self):
        hours = self.trafficPerHour()
        return max(hours, key=lambda h: hours[h])

    def topActiveIps(self, n):
        activeIps = {}
        for i in self.logEntries:
            key = i.ip
            activeIps[key] = activeIps.get(key,0)+1
        activeIps = dict(sorted(activeIps.items(), key=lambda x: x[1], reverse=True)[:n])
        return activeIps
    def uniqueIpCount(self):
        return len({e.ip for e in self.logEntries})
    def IPsWithNRequests(self,n):
        counts = {}
        for i in self.logEntries:
            counts[i.ip] = counts.get(i.ip, 0) + 1
        filtered = {k: v for k, v in counts.items() if v >= n}
        return dict(sorted(filtered.items(), key=lambda i: i[1], reverse=True))
    def requestsPerIpMean(self):
        return round(self.totalNumberOfRequests() / self.uniqueIpCount(),3)
    def topNMostVisitedPaths(self, n):
        popularPaths = {}
        for i in self.logEntries:
            key = i.path or "unknown"
            popularPaths[key] = popularPaths.get(key, 0) + 1
        popularPaths = dict(sorted(popularPaths.items(), key=lambda x: x[1], reverse=True)[:n])
        return popularPaths
    def totalCountOfErrors(self):
        return self._count_by_condition(lambda i: i.is_error())
    def percentageOfErrors(self):
        return round(self.totalCountOfErrors()/self.totalNumberOfRequests() * 100, 3)
    def topPathsWithErrors(self, n):
        errorPaths = {}
        for i in self.logEntries:
            if i.is_error():
                key = i.path or "unknown"
                errorPaths[key] = errorPaths.get(key,0)+1
        errorPaths = dict(sorted(errorPaths.items(), key=lambda x: x[1], reverse=True)[:n])
        return errorPaths
    def totalCountOfBots(self):
        return self._count_by_condition(lambda i: i.is_bot())
    def percentageOfBotRequests(self):
        return round(self.totalCountOfBots()/self.totalNumberOfRequests() * 100, 2)
    def totalCountOfKnownHosts(self):
        return self._count_by_condition(lambda i: i.is_known_host())
    def totalCountOfAliases(self):
        return self._count_by_condition(lambda i: i.has_alias())
    def errorsPerIp(self):
        errorsIp = {}
        for i in self.logEntries:
            if i.is_error():
                errorsIp[i.ip] = errorsIp.get(i.ip, 0) + 1
        return errorsIp
    def requestsPerIp(self):
        requestsIp = {}
        for i in self.logEntries:
            requestsIp[i.ip] = requestsIp.get(i.ip, 0) + 1
        return requestsIp
    def detectPathScanners(self,threshold=60):
        errosIp = self.errorsPerIp()
        requestsIp = self.requestsPerIp()
        percentage = {}
        for k,v in requestsIp.items():
            if requestsIp[k] == 0:
                requestsIp[k] = 1
            percentage[k] = round(errosIp.get(k, 0) / requestsIp[k] * 100, 3)
        filtered_data = {k: v for k, v in percentage.items() if v >= threshold}
        return dict(sorted(filtered_data.items(), key = lambda k:k[1], reverse=True))
    @timer
    @cache_result
    def generateRaportJSON(self, nActiveIps = 5, nRequests = 5, nPaths = 5, nErrors = 5, thresholdToDetect=60):
        """
        Calculates all statistics and saves them into a structured JSON report.
        """
        logger.info("Calculating all Statistics...")
        stats = {}
        stats['Total Number of Requests'] = self.totalNumberOfRequests()
        stats['Number of Requests per Method'] = self.calculateByMethods()
        stats['Mean Requests Per Hour'] = self.requestsPerHourMean()
        stats['Total Traffic in KB'] = self.totalTrafficInKB()
        stats['Average Size of Request'] = self.avgRequestSize()
        stats['Traffic Per Hour'] = self.trafficPerHour()
        stats['Peak Traffic Hours'] = self.peakTrafficHour()
        stats[f'Top {nActiveIps} Active Ips'] = self.topActiveIps(nActiveIps)
        stats['Unique Ip Count'] = self.uniqueIpCount()
        stats[f'IPs With {nRequests} and More Requests'] = self.IPsWithNRequests(nRequests)
        stats['Requests Per Ip Mean'] = self.requestsPerIpMean()
        stats[f'Top {nPaths} Most Visited Paths'] = self.topNMostVisitedPaths(nPaths)
        stats['Total Count Of Errors'] = self.totalCountOfErrors()
        stats['Percentage Of Errors'] = self.percentageOfErrors()
        stats[f'Top Paths {nErrors} With Errors'] = self.topPathsWithErrors(nErrors)
        stats['Total Count Of Bots'] = self.totalCountOfBots()
        stats['Percentage Of Bot Requests'] = self.percentageOfBotRequests()
        stats['Total Count Of Known Hosts'] = self.totalCountOfKnownHosts()
        stats['Total Count Of Aliases'] = self.totalCountOfAliases()
        stats[f'Suspicious Ips with Number Of Errors >= {round(thresholdToDetect*100,2)}%'] = self.detectPathScanners(threshold=thresholdToDetect)
        logger.info("All Statistics have been calculated. Saving results into JSON...")
        try:
            os.makedirs(os.path.dirname(self.filenameOfStats), exist_ok=True)
            with open(self.filenameOfStats, 'w') as f:
                json.dump(stats, f, indent=4)
            logger.info("Report is ready")
            return stats
        except FileNotFoundError as e:
            logger.error(f"Error while saving stats: {e}")
            raise