"""
Fix for Database Download Error: "can't concat str to bytes"
=============================================================
This script patches database.py to handle both bytes and str responses
from requests.iter_lines() to prevent type concatenation errors.

Issue: response.iter_lines(decode_unicode=True) returns bytes in some
       environments, causing "line + '\\n'" to fail with TypeError.

Solution: Explicitly decode bytes to str before concatenation.
"""

from pathlib import Path

def apply_database_fix():
    """Applies the database download fix to database.py"""

    file_path = Path(__file__).parent / "database.py"

    if not file_path.exists():
        print(f"❌ Error: {file_path} not found!")
        return False

    # Backup original file
    backup_path = file_path.with_suffix('.py.backup_db')
    with open(file_path, 'r', encoding='utf-8') as f:
        original_content = f.read()

    with open(backup_path, 'w', encoding='utf-8') as f:
        f.write(original_content)
    print(f"✅ Backup created: {backup_path}")

    # Replace the problematic section
    old_code = '''        # Stream into temporary staging file
        with open(tmp_file, "w", encoding="utf-8") as f:
            for line in response.iter_lines(decode_unicode=True):
                if line:
                    f.write(line + "\\n")
                    cleaned = line.strip()
                    if not cleaned.startswith("#") and re.match(r"^[a-fA-F0-9]{64}$", cleaned):
                        valid_hashes.add(cleaned.lower())'''

    new_code = '''        # Stream into temporary staging file
        with open(tmp_file, "w", encoding="utf-8") as f:
            for line in response.iter_lines(decode_unicode=True):
                if line:
                    # FIX: Ensure line is str, not bytes (handle both types)
                    if isinstance(line, bytes):
                        line = line.decode('utf-8', errors='ignore')

                    f.write(line + "\\n")
                    cleaned = line.strip()
                    if not cleaned.startswith("#") and re.match(r"^[a-fA-F0-9]{64}$", cleaned):
                        valid_hashes.add(cleaned.lower())'''

    modified_content = original_content.replace(old_code, new_code)

    # Verify the replacement worked
    if modified_content == original_content:
        print("⚠️  Warning: Pattern not found. Trying alternative fix...")

        # Alternative fix: replace just the critical line
        modified_content = original_content.replace(
            'for line in response.iter_lines(decode_unicode=True):',
            'for line in response.iter_lines():'
        )

        modified_content = modified_content.replace(
            '                if line:\n                    f.write(line + "\\n")',
            '''                if line:
                    # FIX: Explicitly decode bytes to str
                    line_str = line.decode('utf-8', errors='ignore') if isinstance(line, bytes) else line
                    f.write(line_str + "\\n")'''
        )

    # Write patched file
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write(modified_content)

    print(f"✅ Fix applied to {file_path}")
    print("\n📊 Changes Applied:")
    print("   - Added explicit bytes-to-str conversion")
    print("   - Handles both bytes and str responses from requests library")
    print("   - Prevents TypeError: can't concat str to bytes")

    return True

def test_database_download():
    """Tests the fixed database download function"""
    print("\n🧪 Testing Database Download Fix...")
    print("=" * 60)

    import sys
    sys.path.insert(0, str(Path(__file__).parent))

    # Force reload of the module
    if 'database' in sys.modules:
        del sys.modules['database']

    try:
        from database import download_database

        print("Attempting to download database with fix applied...")
        download_database()
        print("✅ Database download successful!")
        return True

    except Exception as e:
        print(f"❌ Database download failed: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    print("=" * 70)
    print("  SecurE Antivirus - Database Download Fix Utility")
    print("=" * 70)
    print("\nThis script will fix the database download error:")
    print("  ERROR: can't concat str to bytes")
    print("\nThe fix will:")
    print("  1. Backup database.py → database.py.backup_db")
    print("  2. Add explicit bytes-to-str conversion")
    print("  3. Test the database download")
    print("\n")

    response = input("Apply fix? (yes/no): ").strip().lower()

    if response in ['yes', 'y']:
        print("\n🔧 Applying fix...\n")

        if apply_database_fix():
            print("\n🔧 Testing fixed database download...\n")
            if test_database_download():
                print("\n✅ Fix completed and verified successfully!")
            else:
                print("\n⚠️  Fix applied but test failed. Check error messages above.")
        else:
            print("\n❌ Fix failed. Please check error messages above.")
    else:
        print("\n❌ Fix cancelled by user.")
