# Typhoon
A lightweight, CLI-based password generation and analysis tool

# Using the program
You can run the program either directly as a script (./typhoon.py, python3 typhoon.py, etc.) from the same directory as the files, or install the program to allow for it to be run from any directory. To view all usable flags, run the command with the argument "-h" included (to view the help menu for subcommands, include the subcommand as well).

# How it works
Typhoon is a completely local, CLI-based tool. It has 2 different modes, generation and analysis mode. Generation mode will generate a password in line with best practices (at least 1 lowercase letter, uppercase letter, number, and special character) with a user-defined length (or 16 if no length is specified). The generated password will also be automatically analyzed with the program's analysis mode to determine the strength of the password. Analysis mode will analyze a user-provided password to determine its strength in accordance with common best practices (Note: it is advised to use this mode without providing the password as a CLI argument, as this can lead to it being viewable in terminal history logs). You can also provide a file or directory path to check the provided password against common passwords found in that file (or all files in that directory, if a directory was provided). Note that a directory search can be recursive if the --recursive flag is used, otherwise it will not check nested subdirectories. To view all options for a command(s), refer to the help menu with the -h flag.
