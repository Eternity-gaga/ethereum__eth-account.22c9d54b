#!/usr/bin/env python3

import os
import sys
import re
from pathlib import Path


def _find_files(project_root):
    path_exclude_pattern = r"\.git($|\/)|venv|_build"
    file_exclude_pattern = r"fill_template_vars\.py|\.swp$"
    filepaths = []
    for dir_path, _dir_names, file_names in os.walk(project_root):
        if not re.search(path_exclude_pattern, dir_path):
            for file in file_names:
                if not re.search(file_exclude_pattern, file):
                    filepaths.append(str(Path(dir_path, file)))

    return filepaths


def _replace(pattern, replacement, project_root):
    print(f"Replacing values: {pattern}")
    for file in _find_files(project_root):
        try:
            with open(file) as f:
                content = f.read()
            content = re.sub(pattern, replacement, content)
            with open(file, "w") as f:
                f.write(content)
        except UnicodeDecodeError:
            pass


def main():
    """TODO: Implement this function"""
    if len(sys.argv) < 3:
        print("Usage: python script.py <pattern> <replacement> [project_root]")
        sys.exit(1)
    
    pattern = sys.argv[1]
    replacement = sys.argv[2]
    project_root = sys.argv[3] if len(sys.argv) > 3 else os.getcwd()
    
    _replace(pattern, replacement, project_root)


if __name__ == "__main__":
    main()
