import os
import time
import scanner
import shutil

# Setup dummy directories and files
TEST_DIR = "test_scan_dir"
SAFE_FILE = os.path.join(TEST_DIR, "safe.txt")
EICAR_FILE = os.path.join(TEST_DIR, "eicar.com")

if os.path.exists(TEST_DIR):
    shutil.rmtree(TEST_DIR)
os.makedirs(TEST_DIR)

import hashlib
# Custom test string to bypass Windows Defender
EICAR_STR = r"MY_CUSTOM_TEST_VIRUS_STRING_NOT_EICAR"
with open(EICAR_FILE, "w") as f:
    f.write(EICAR_STR)

# Calculate the actual hash of the file that was written to disk
actual_hash = hashlib.sha256()
with open(EICAR_FILE, "rb") as f:
    actual_hash.update(f.read())
    
# Create a fake database
signatures = {
    actual_hash.hexdigest(): "Custom Test File" 
}

print("Starting scan test...")
start_time = time.time()

# Mocking YARA rules as None for this test since we might not have the rule file setup here easily
# or we can try to load it if it exists.
yara_rules = None

infected = scanner.scan_directory(TEST_DIR, signatures, yara_rules)

end_time = time.time()
print(f"Scan finished in {end_time - start_time:.4f} seconds")
print(f"Infected files found: {infected}")

assert EICAR_FILE in infected
assert SAFE_FILE not in infected

print("Test Passed!")

# Cleanup
shutil.rmtree(TEST_DIR)
