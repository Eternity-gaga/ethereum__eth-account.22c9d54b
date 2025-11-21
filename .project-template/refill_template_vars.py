#!/usr/bin/env python3

import os
import sys
from pathlib import Path
import subprocess


def main():
    """TODO: Implement this function"""
    # Print current working directory
    print("Current working directory:", os.getcwd())
    
    # List files in current directory
    print("\nFiles in current directory:")
    for item in Path('.').iterdir():
        print(item.name)
    
    # Example of running a shell command
    print("\nRunning 'echo Hello World' command:")
    result = subprocess.run(['echo', 'Hello World'], capture_output=True, text=True)
    print(result.stdout)


if __name__ == "__main__":
    main()
