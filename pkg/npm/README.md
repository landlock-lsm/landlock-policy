# Landlock Policy

This package ships the canonical [Landlock Policy JSON Schema](https://github.com/landlock-lsm/landlock-policy/blob/19c67e4f28e9a495180cf27674c286a9fd20a125/schema/landlock-policy.json).
It contains no JavaScript and does not apply or enforce policies.

The goal for a future release is to provide a TypeScript library for Node.js
that can load and enforce policies compatible with the Landlock Policy
specification and its reference implementation.
