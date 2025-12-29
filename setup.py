"""
Minimal setup.py for pip compatibility.

This file ensures compatibility with pip and other tools that don't
support pyproject.toml natively. The actual configuration is in
pyproject.toml and managed by Poetry.

For development, use Poetry:
    poetry install
    poetry run complio

For production, use pip:
    pip install complio
"""

from setuptools import setup

# All configuration is in pyproject.toml
# This file exists only for pip compatibility
setup()
