"""
utils.py provides general-purpose utility functions and decorators.
"""
import time
from .log import logger
import functools

def timer(function):
    """
    A decorator that measures and logs the execution time of a function.
    """
    @functools.wraps(function)
    def decorator(*args, **kwargs):
        start = time.time()
        result = function(*args, **kwargs)
        end = time.time()
        logger.info(f"Function {function.__name__} processed in {end-start:.4f}s")
        return result
    return decorator


def cache_result(func):
    """
    A decorator that caches the return value of a class method.
    Results are stored in a _stats_cache dictionary.
    If the method is called again with the exact same
    arguments, the cached result is returned.
    """
    @functools.wraps(func)
    def wrapper(self, *args, **kwargs):
        if not hasattr(self, '_stats_cache'):
            self._stats_cache = {}

        cache_key = (func.__name__, args, tuple(kwargs.items()))

        if cache_key not in self._stats_cache:
            self._stats_cache[cache_key] = func(self, *args, **kwargs)
        return self._stats_cache[cache_key]

    return wrapper