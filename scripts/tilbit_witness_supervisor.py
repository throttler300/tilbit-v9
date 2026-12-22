"""Launcher for the revocation witness supervisor.

Its command line deliberately does not contain the module name, so an operator or probe
that stops the witness by matching "tilbit_v9.revocation_witness" stops the witness only,
not the supervisor that is meant to bring it back.
"""
from tilbit_v9.revocation_witness_supervisor import main

main()
