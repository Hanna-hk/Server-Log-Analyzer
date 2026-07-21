"""
exceptions.py defines custom exception classes
"""
class ReadFileException (Exception):
    def __init__(self, filename, message = "Incorrect file type"):
        self.message = f"{message} for {filename}. Might be .csv or .log"
        super().__init__(self.message)

class InvalidIPException(Exception):
    def __init__(self, line, message = "Error in search for IP address in line"):
        self.message = f"{message} {line}"
        super().__init__(self.message)

class InvalidDateException(Exception):
    def __init__(self, line, message = "Error in search for Date in line"):
        self.message = f"{message} {line}"
        super().__init__(self.message)