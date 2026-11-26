import os

# Faster password hashing for the test-suite only (must be set before stma is imported).
os.environ.setdefault("STMA_PBKDF2_ITERATIONS", "2000")
