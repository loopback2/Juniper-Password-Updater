#!/usr/bin/env python3
"""
Juniper Password Change Script
Safely updates local user passwords on Juniper devices using Netmiko

OVERVIEW:
This script automates password changes on Juniper network devices. It connects via SSH,
enters configuration mode, changes the password interactively, and optionally verifies
the new password works. All operations are logged to a CSV file for audit purposes.

FEATURES:
1. Test connectivity to Juniper devices
2. Change passwords in DRY RUN mode (preview changes without committing)
3. Change passwords in LIVE mode (commit changes and verify new password)
4. Bulk password changes from a device list file (process 30-40+ devices)
5. View summary reports of all operations from CSV log

HOW IT WORKS:
- Connects to device via SSH using Netmiko library
- Validates that the target user exists on the device
- Enters configuration mode (prompt changes from ">" to "#")
- Sends password change command and handles interactive prompts
- Shows configuration diff before committing
- Commits changes (or rolls back in dry run mode)
- Verifies new password by attempting to login with it
- Logs everything to CSV file for audit trail

SAFETY FEATURES:
- User validation (checks if user exists before attempting change)
- Dry run mode (preview changes without committing)
- Password verification (confirms new password works)
- Pre-flight connectivity check (for bulk operations)
- Continue-on-failure (bulk mode continues even if one device fails)
- Comprehensive logging (CSV audit trail of all operations)
"""

import getpass  # This library allows secure password input (hides password as you type)
import logging  # This library provides detailed logging to track what the script is doing
import csv  # This library handles reading and writing CSV files for our audit log
from datetime import datetime  # This gives us timestamps for logging operations
from netmiko import ConnectHandler  # This is the main library that handles SSH connections to Juniper devices
from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException  # These are specific error types we need to catch

# Configure logging - this sets up how we track what the script is doing
logging.basicConfig(
    level=logging.INFO,  # INFO level shows normal operations (DEBUG would show more detail)
    format='%(asctime)s - %(levelname)s - %(message)s'  # Format: timestamp - level - message
)
logger = logging.getLogger(__name__)  # This creates our logger object that we use throughout the script

# CSV log file name - this file stores a permanent record of all password changes
CSV_LOG_FILE = "password_change_log.csv"  # All operations are logged here for audit purposes


def initialize_csv_log():
    """Initialize CSV log file with headers if it doesn't exist"""
    try:
        with open(CSV_LOG_FILE, 'x', newline='') as csvfile:  # 'x' mode creates file only if it doesn't exist
            writer = csv.writer(csvfile)  # This creates a CSV writer object
            writer.writerow([  # This writes the header row with column names
                'Timestamp', 'Device_IP', 'Device_Hostname', 'Target_User',
                'Admin_User', 'Operation', 'Status', 'Verified', 'Message'
            ])
            logger.info(f"Created new CSV log file: {CSV_LOG_FILE}")
    except FileExistsError:  # If file already exists, that's okay - we'll just append to it
        logger.info(f"CSV log file already exists: {CSV_LOG_FILE}")


def log_to_csv(device_ip, hostname, target_user, admin_user, operation, status, verified, message):
    """
    Log operation to CSV file - this creates a permanent audit trail of all password changes

    Args:
        device_ip (str): IP address of device
        hostname (str): Hostname of device
        target_user (str): User whose password was changed
        admin_user (str): Admin user who made the change
        operation (str): Operation type (e.g., 'PASSWORD_CHANGE', 'DRY_RUN')
        status (str): 'SUCCESS' or 'FAILED'
        verified (str): 'YES', 'NO', or 'N/A'
        message (str): Additional details
    """
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')  # Get current time in readable format

    try:
        with open(CSV_LOG_FILE, 'a', newline='') as csvfile:  # 'a' mode appends to existing file without overwriting
            writer = csv.writer(csvfile)  # Creates CSV writer object to handle formatting
            writer.writerow([  # Writes a new row with all the operation details
                timestamp, device_ip, hostname, target_user,  # When, where, and who
                admin_user, operation, status, verified, message  # By whom, what happened, and result
            ])
        logger.debug(f"Logged to CSV: {device_ip} - {status}")  # Confirm the log was written
    except Exception as e:  # If we can't write to the log file, log the error
        logger.error(f"Failed to write to CSV log: {str(e)}")


def get_hostname(connection):
    """
    Extract hostname from Juniper device using the proper configuration command

    Args:
        connection: Active Netmiko connection (already connected to device)

    Returns:
        str: Hostname of the device (e.g., "R1"), or empty string if unable to retrieve
    """
    try:
        # Run Juniper command to get hostname from configuration
        output = connection.send_command("show configuration system host-name | display set")  # This returns something like "set system host-name R1"

        # Parse output like: "set system host-name R1"
        if "set system host-name" in output:  # Check if we got valid output
            hostname = output.split("set system host-name")[1].strip()  # Extract just the hostname part (e.g., "R1")
            return hostname
        else:
            # Fallback to prompt parsing if command fails (less reliable but better than nothing)
            prompt = connection.find_prompt()  # Gets something like "pando@R1>" or "admin@R2#"
            hostname = prompt.split('@')[-1].strip('>').strip('#')  # Extracts "R1" from "pando@R1>"
            return hostname
    except Exception as e:  # If anything goes wrong, log it and return empty string
        logger.warning(f"Could not retrieve hostname: {str(e)}")
        return ""


def validate_user_exists(connection, username):
    """
    Check if a user exists on the Juniper device before attempting password change
    This prevents wasting time trying to change passwords for non-existent users

    Args:
        connection: Active Netmiko connection (already connected to device)
        username (str): Username to check (e.g., "netadmin", "pando")

    Returns:
        tuple: (exists: bool, message: str) - True if user exists, False if not
    """
    try:
        # Run Juniper command to check if user exists in configuration
        output = connection.send_command(f"show configuration system login user {username} | display set")  # This shows user config if it exists

        # If user exists, we'll see configuration lines like "set system login user netadmin class super-user"
        # If user doesn't exist, output will be empty
        if f"set system login user {username}" in output:  # Check if we got any config lines for this user
            logger.info(f"✓ User '{username}' exists on device")
            return True, f"User '{username}' exists"  # User found - safe to proceed with password change
        else:
            logger.warning(f"✗ User '{username}' does not exist on device")
            return False, f"User '{username}' does not exist on this device"  # User not found - skip this device
    except Exception as e:  # If command fails for any reason, treat as validation failure
        logger.error(f"Error checking if user exists: {str(e)}")
        return False, f"Error validating user: {str(e)}"


def verify_password(device_ip, username, password, timeout=30):
    """
    Verify that a password works by attempting to connect

    Args:
        device_ip (str): IP address of the device
        username (str): Username to test
        password (str): Password to test
        timeout (int): Connection timeout in seconds

    Returns:
        tuple: (success: bool, message: str, hostname: str)
    """
    device = {
        'device_type': 'juniper_junos',
        'host': device_ip,
        'username': username,
        'password': password,
        'timeout': timeout,
    }

    try:
        logger.info(f"Verifying password for {username}@{device_ip}...")
        connection = ConnectHandler(**device)
        hostname = get_hostname(connection)
        logger.info(f"✓ Password verification successful for {username}@{device_ip}")
        connection.disconnect()
        return True, "Password verified successfully", hostname

    except NetmikoAuthenticationException:
        logger.error(f"✗ Password verification FAILED for {username}@{device_ip} - Authentication failed")
        return False, "Authentication failed - password may be incorrect", ""
    except NetmikoTimeoutException:
        logger.error(f"✗ Password verification FAILED for {username}@{device_ip} - Connection timeout")
        return False, "Connection timeout", ""
    except Exception as e:
        logger.error(f"✗ Password verification FAILED for {username}@{device_ip}: {str(e)}")
        return False, f"Verification error: {str(e)}", ""


def test_connection(device_ip, username, password):
    """
    Test connection to a Juniper device

    Args:
        device_ip (str): IP address of the device
        username (str): Username for authentication
        password (str): Password for authentication

    Returns:
        bool: True if connection successful, False otherwise
    """
    device = {
        'device_type': 'juniper_junos',
        'host': device_ip,
        'username': username,
        'password': password,
        'timeout': 30,
        'session_log': 'netmiko_session.log'  # Log all session activity
    }

    try:
        logger.info(f"Attempting to connect to {device_ip}...")
        connection = ConnectHandler(**device)

        # Get hostname to verify connection
        hostname = connection.find_prompt()
        logger.info(f"Successfully connected to {device_ip}")
        logger.info(f"Device prompt: {hostname}")

        # Get basic device info
        output = connection.send_command("show version | match Hostname")
        logger.info(f"Device info: {output}")

        connection.disconnect()
        logger.info(f"Disconnected from {device_ip}")
        return True

    except NetmikoTimeoutException:
        logger.error(f"Connection timeout to {device_ip}")
        return False
    except NetmikoAuthenticationException:
        logger.error(f"Authentication failed to {device_ip}")
        return False
    except Exception as e:
        logger.error(f"Error connecting to {device_ip}: {str(e)}")
        return False


def change_user_password(device_ip, admin_username, admin_password, target_user, new_password, dry_run=False, verify=True):
    """
    Change password for a user on a Juniper device

    Args:
        device_ip (str): IP address of the device
        admin_username (str): Admin username for authentication
        admin_password (str): Admin password for authentication
        target_user (str): Username whose password will be changed
        new_password (str): New password to set
        dry_run (bool): If True, show commands but don't commit
        verify (bool): If True, verify the new password works after commit

    Returns:
        tuple: (success: bool, message: str, verified: bool, hostname: str)
    """
    device = {
        'device_type': 'juniper_junos',
        'host': device_ip,
        'username': admin_username,
        'password': admin_password,
        'timeout': 60,
        'session_log': f'password_change_{device_ip}_{target_user}.log'
    }

    hostname = ""

    try:
        # Step 1: Connect to the device via SSH
        logger.info(f"Connecting to {device_ip} to change password for user '{target_user}'...")
        connection = ConnectHandler(**device)  # This establishes SSH connection using Netmiko
        hostname = get_hostname(connection)  # Get the device hostname (e.g., "R1")
        logger.info(f"Connected to {hostname} ({device_ip})")

        # Step 2: Validate that the target user exists on this device
        logger.info(f"Validating user '{target_user}' exists...")
        user_exists, validation_msg = validate_user_exists(connection, target_user)  # Check if user exists before trying to change password

        if not user_exists:  # If user doesn't exist, no point continuing
            logger.error(f"User validation failed: {validation_msg}")
            connection.disconnect()  # Close SSH connection
            return False, validation_msg, False, hostname  # Return failure

        logger.info(f"User validation successful: {validation_msg}")

        # Step 3: Enter configuration mode (changes prompt from ">" to "#")
        logger.info("Entering configuration mode...")
        connection.config_mode()  # This sends "configure" command and handles prompt change

        # Verify we're actually in config mode by checking the prompt
        current_prompt = connection.find_prompt()  # Gets current prompt (should have "#" now)
        logger.info(f"Current prompt: {current_prompt}")
        if "#" not in current_prompt:  # If we don't see "#", something went wrong
            return False, "Failed to enter configuration mode", False, hostname

        # Step 4: Send the password change command
        logger.info(f"Setting password for user '{target_user}'...")
        command = f"set system login user {target_user} authentication plain-text-password"  # This is the Juniper command to change password

        # Use send_command_timing for interactive prompts (Juniper will ask for password twice)
        output = connection.send_command_timing(command, delay_factor=2)  # delay_factor=2 gives extra time for prompts to appear
        logger.debug(f"Initial output: {output}")

        # Step 5: Handle the interactive password prompts (Juniper asks twice for confirmation)
        if "New password:" in output or "password:" in output.lower():  # Check if we got the first password prompt
            logger.info("Received first password prompt, sending new password...")
            output = connection.send_command_timing(new_password, delay_factor=2)  # Send the new password
            logger.debug(f"After first password: {output}")

            # Check for the confirmation prompt (Juniper asks you to type password again)
            if "Retype new password:" in output or "retype" in output.lower():  # Check if we got the confirmation prompt
                logger.info("Received confirmation prompt, sending password again...")
                output = connection.send_command_timing(new_password, delay_factor=2)  # Send the same password again to confirm
                logger.debug(f"After confirmation: {output}")
            else:  # If we didn't get confirmation prompt, something went wrong
                connection.send_command("rollback")  # Undo any changes
                connection.send_command("exit")  # Exit config mode
                connection.disconnect()  # Close connection
                return False, "Did not receive password confirmation prompt"
        else:  # If we didn't get the initial password prompt, something went wrong
            connection.send_command("rollback")  # Undo any changes
            connection.exit_config_mode()  # Exit config mode properly
            connection.disconnect()  # Close connection
            return False, "Did not receive initial password prompt", False, hostname

        # Step 6: Check if there were any errors during password change
        if "error" in output.lower():  # Look for error messages in the output
            logger.error(f"Error in output: {output}")
            connection.send_command("rollback")  # Undo the changes
            connection.exit_config_mode()  # Exit config mode
            connection.disconnect()  # Close connection
            return False, f"Error during password change: {output}", False, hostname

        # Step 7: Show what configuration changes were made (before committing)
        logger.info("Checking configuration changes...")
        show_output = connection.send_command("show | compare")  # This shows the diff of what will be committed
        logger.info(f"Configuration changes:\n{show_output}")

        # Step 8: Decide whether to commit or rollback (based on dry_run flag)
        if dry_run:  # If this is a dry run, don't actually commit the changes
            logger.info("DRY RUN MODE - Rolling back changes...")
            connection.send_command("rollback")  # Undo the changes (they were never committed)
            connection.exit_config_mode()  # Exit config mode
            connection.disconnect()  # Close connection
            return True, f"DRY RUN: Would have made these changes:\n{show_output}", False, hostname  # Return success with preview

        # Step 9: Commit the changes (this makes them permanent on the device)
        logger.info("Committing configuration...")
        commit_output = connection.send_command("commit", delay_factor=2)  # Send "commit" command to save changes
        logger.info(f"Commit output: {commit_output}")

        if "commit complete" in commit_output.lower():  # Check if commit was successful
            logger.info("Password change committed successfully!")
            connection.exit_config_mode()  # Exit config mode
            connection.disconnect()  # Close SSH connection

            # Step 10: Verify the new password actually works by trying to login with it
            verified = False  # Track whether verification succeeded
            if verify:  # Only verify if verify flag is True
                logger.info("Verifying new password...")
                print("\n" + "=" * 60)
                print("VERIFYING NEW PASSWORD")
                print("=" * 60)

                # Wait a moment for the change to take effect on the device
                import time
                time.sleep(2)  # Give device 2 seconds to apply the change

                verify_success, verify_msg, _ = verify_password(device_ip, target_user, new_password)  # Try to login with new password
                verified = verify_success  # Store verification result

                if verify_success:  # If we successfully logged in with new password
                    logger.info(f"✓ Password verification successful!")
                    return True, f"Password changed and verified successfully", True, hostname  # Return success with verification
                else:  # If verification failed (couldn't login with new password)
                    logger.warning(f"⚠ Password changed but verification failed: {verify_msg}")
                    return True, f"Password changed but verification failed: {verify_msg}", False, hostname  # Return success but unverified
            else:  # If verification was skipped
                return True, "Password changed and committed successfully (verification skipped)", False, hostname
        else:  # If commit failed
            logger.error(f"Commit may have failed: {commit_output}")
            connection.send_command("rollback")  # Try to undo the changes
            connection.exit_config_mode()
            connection.disconnect()
            return False, f"Commit failed: {commit_output}", False, hostname

    except Exception as e:
        logger.error(f"Error changing password on {device_ip}: {str(e)}")
        return False, f"Exception occurred: {str(e)}", False, hostname


def load_device_list(filename):
    """
    Load device IP addresses from a text file

    Args:
        filename (str): Path to file containing IP addresses (one per line)

    Returns:
        list: List of IP addresses

    Example file format (devices.txt):
        # This is a comment - lines starting with # are ignored
        10.30.0.240
        10.30.0.241
        10.30.0.242
        # Another comment
        10.30.0.243
    """
    devices = []  # List to store IP addresses
    try:
        with open(filename, 'r') as f:  # Open the file for reading
            for line in f:  # Read file line by line
                line = line.strip()  # Remove whitespace from beginning and end
                # Skip empty lines and comments (lines starting with #)
                if line and not line.startswith('#'):  # If line has content and isn't a comment
                    devices.append(line)  # Add this IP address to our list
        logger.info(f"Loaded {len(devices)} devices from {filename}")
        return devices  # Return the list of IP addresses
    except FileNotFoundError:  # If file doesn't exist
        logger.error(f"Device list file not found: {filename}")
        return []  # Return empty list
    except Exception as e:  # If any other error occurs
        logger.error(f"Error reading device list: {str(e)}")
        return []  # Return empty list


def preflight_check(device_list, username, password):
    """
    Test connectivity to all devices before bulk operation
    This prevents wasting time on unreachable devices

    Args:
        device_list (list): List of device IP addresses to test
        username (str): Username for authentication
        password (str): Password for authentication

    Returns:
        tuple: (reachable_devices: list, unreachable_devices: list)
    """
    print("\n" + "=" * 60)
    print("PRE-FLIGHT CONNECTIVITY CHECK")
    print("=" * 60)
    print(f"Testing connectivity to {len(device_list)} devices...")
    print()

    reachable = []  # List to store devices we can connect to
    unreachable = []  # List to store devices we can't connect to

    for i, device_ip in enumerate(device_list, 1):  # Loop through each device in the list
        print(f"[{i}/{len(device_list)}] Testing {device_ip}...", end=" ", flush=True)  # Show progress

        success, message, hostname = verify_password(device_ip, username, password, timeout=15)  # Try to connect (15 second timeout)

        if success:  # If we can connect to this device
            print(f"✓ OK ({hostname})")
            reachable.append({'ip': device_ip, 'hostname': hostname})  # Add to reachable list
        else:  # If we can't connect to this device
            print(f"✗ FAILED ({message})")
            unreachable.append({'ip': device_ip, 'reason': message})  # Add to unreachable list with reason

    # Show summary of pre-flight check
    print()
    print("=" * 60)
    print(f"Reachable:   {len(reachable)}/{len(device_list)}")  # How many devices are reachable
    print(f"Unreachable: {len(unreachable)}/{len(device_list)}")  # How many devices are unreachable
    print("=" * 60)

    if unreachable:  # If there are any unreachable devices, list them
        print("\n⚠️  Unreachable devices:")
        for device in unreachable:
            print(f"  - {device['ip']}: {device['reason']}")

    return reachable, unreachable  # Return both lists so caller can decide what to do


def bulk_password_change(device_list, admin_username, admin_password, target_user, new_password, dry_run=False):
    """
    Change password on multiple devices

    Args:
        device_list (list): List of device IP addresses
        admin_username (str): Admin username for authentication
        admin_password (str): Admin password for authentication
        target_user (str): Username whose password will be changed
        new_password (str): New password to set
        dry_run (bool): If True, show commands but don't commit

    Returns:
        dict: Summary of results
    """
    results = {
        'total': len(device_list),
        'successful': [],
        'failed': [],
        'verified': [],
        'unverified': []
    }

    operation = "BULK_DRY_RUN" if dry_run else "BULK_PASSWORD_CHANGE"
    mode_text = "DRY RUN" if dry_run else "LIVE"

    print("\n" + "=" * 60)
    print(f"BULK PASSWORD CHANGE - {mode_text}")
    print("=" * 60)
    print(f"Total devices: {len(device_list)}")
    print(f"Target user:   {target_user}")
    print("=" * 60)
    print()

    import time

    for i, device_ip in enumerate(device_list, 1):
        print(f"\n[{i}/{len(device_list)}] Processing {device_ip}...")
        print("-" * 60)

        success, message, verified, hostname = change_user_password(
            device_ip, admin_username, admin_password,
            target_user, new_password, dry_run, verify=(not dry_run)
        )

        # Log to CSV
        status = "SUCCESS" if success else "FAILED"
        verified_str = "YES" if verified else ("NO" if not dry_run and success else "N/A")

        log_to_csv(
            device_ip, hostname, target_user, admin_username,
            operation, status, verified_str, message
        )

        # Track results
        hostname_display = hostname if hostname else "Unknown"
        if success:
            results['successful'].append({'ip': device_ip, 'hostname': hostname})
            if verified:
                results['verified'].append({'ip': device_ip, 'hostname': hostname})
            elif not dry_run:
                results['unverified'].append({'ip': device_ip, 'hostname': hostname})
            print(f"✓ SUCCESS: {hostname_display} ({device_ip})")
            if verified:
                print(f"  ✓ Password verified")
        else:
            results['failed'].append({'ip': device_ip, 'hostname': hostname, 'error': message})
            print(f"✗ FAILED: {hostname_display} ({device_ip})")
            print(f"  Error: {message}")

            # If user doesn't exist, highlight it
            if "does not exist" in message.lower():
                print(f"  ⚠️  User '{target_user}' not found on this device")

        # Small delay between devices to avoid overwhelming the network
        if i < len(device_list):
            time.sleep(2)

    return results


def generate_summary_report():
    """Generate and display a summary report from the CSV log"""
    try:
        with open(CSV_LOG_FILE, 'r') as csvfile:
            reader = csv.DictReader(csvfile)
            rows = list(reader)

            if not rows:
                print("No operations logged yet.")
                return

            print("\n" + "=" * 80)
            print("PASSWORD CHANGE SUMMARY REPORT")
            print("=" * 80)
            print(f"Log file: {CSV_LOG_FILE}")
            print(f"Total operations: {len(rows)}")
            print()

            # Count statistics
            total = len(rows)
            successful = sum(1 for row in rows if row['Status'] == 'SUCCESS')
            failed = sum(1 for row in rows if row['Status'] == 'FAILED')
            verified = sum(1 for row in rows if row['Verified'] == 'YES')
            dry_runs = sum(1 for row in rows if row['Operation'] == 'DRY_RUN')
            live_changes = sum(1 for row in rows if row['Operation'] == 'PASSWORD_CHANGE')

            print("STATISTICS:")
            print(f"  Total operations:     {total}")
            print(f"  Successful:           {successful} ({successful/total*100:.1f}%)")
            print(f"  Failed:               {failed} ({failed/total*100:.1f}%)")
            print(f"  Verified:             {verified}")
            print(f"  Dry runs:             {dry_runs}")
            print(f"  Live changes:         {live_changes}")
            print()

            # Show recent operations
            print("RECENT OPERATIONS (last 10):")
            print("-" * 100)
            print(f"{'Time':<20} {'Hostname':<20} {'IP Address':<16} {'User':<12} {'Status':<10} {'Verified':<10}")
            print("-" * 100)

            for row in rows[-10:]:
                timestamp = row['Timestamp'].split()[1]  # Just show time
                hostname = row['Device_Hostname'] or "N/A"
                ip = row['Device_IP']
                user = row['Target_User']
                status = row['Status']
                verified_status = row['Verified']

                print(f"{timestamp:<20} {hostname:<20} {ip:<16} {user:<12} {status:<10} {verified_status:<10}")

            print("=" * 80)

            # Show any failures
            failures = [row for row in rows if row['Status'] == 'FAILED']
            if failures:
                print("\n⚠️  FAILED OPERATIONS:")
                print("-" * 80)
                for row in failures:
                    hostname_display = f"{row['Device_Hostname']}" if row['Device_Hostname'] else "Unknown"
                    print(f"  {row['Timestamp']} - {hostname_display} ({row['Device_IP']})")
                    print(f"    User: {row['Target_User']}")
                    print(f"    Message: {row['Message']}")
                    print()

            # Show unverified password changes
            unverified = [row for row in rows if row['Operation'] == 'PASSWORD_CHANGE'
                         and row['Status'] == 'SUCCESS' and row['Verified'] == 'NO']
            if unverified:
                print("\n⚠️  UNVERIFIED PASSWORD CHANGES:")
                print("-" * 80)
                for row in unverified:
                    hostname_display = f"{row['Device_Hostname']}" if row['Device_Hostname'] else "Unknown"
                    print(f"  {row['Timestamp']} - {hostname_display} ({row['Device_IP']})")
                    print(f"    User: {row['Target_User']}")
                    print(f"    ⚠️  Please manually verify this password change!")
                    print()

    except FileNotFoundError:
        print(f"Log file not found: {CSV_LOG_FILE}")
    except Exception as e:
        print(f"Error generating report: {str(e)}")


def main():
    """
    Main function - this is the entry point of the script

    This function provides a menu-driven interface with 5 modes:
    1. Test connection only - verify you can connect to a device
    2. DRY RUN mode - show what would change without committing
    3. LIVE mode - actually change the password and commit
    4. BULK mode - change passwords on multiple devices from a file
    5. REPORT mode - view summary of all operations from CSV log
    """
    print("=" * 60)
    print("Juniper Password Change Script")
    print("=" * 60)
    print()

    # Initialize CSV log file (creates it if it doesn't exist)
    initialize_csv_log()

    # Available test devices (you can add more here)
    devices = {
        'R1': '10.30.0.240',  # Test device 1
        'R2': '10.30.0.241'   # Test device 2
    }

    print("Available devices:")
    for name, ip in devices.items():  # Show the user what devices are available
        print(f"  {name}: {ip}")
    print()

    # Show menu and get user's choice
    print("Select mode:")
    print("  1. Test connection only")  # Just test if we can connect
    print("  2. Change password (DRY RUN - no commit)")  # Preview changes without committing
    print("  3. Change password (LIVE - will commit)")  # Actually change the password
    print("  4. Bulk password change (from device list file)")  # Process multiple devices
    print("  5. View summary report")  # View audit log of all operations
    print()

    mode = input("Enter choice (1/2/3/4/5): ").strip()  # Get user's choice

    if mode == "1":
        # Connection test mode
        print("\n" + "=" * 60)
        print("CONNECTION TEST MODE")
        print("=" * 60)

        username = input("\nUsername: ").strip()
        password = getpass.getpass("Password: ")

        print("\nTesting connections...")
        print("-" * 60)

        results = {}
        for name, ip in devices.items():
            print(f"\nTesting {name} ({ip})...")
            results[name] = test_connection(ip, username, password)

        print("\n" + "=" * 60)
        print("Connection Test Summary:")
        print("=" * 60)
        for name, success in results.items():
            status = "✓ SUCCESS" if success else "✗ FAILED"
            print(f"{name} ({devices[name]}): {status}")

    elif mode in ["2", "3"]:
        # Password change mode
        dry_run = (mode == "2")
        mode_text = "DRY RUN" if dry_run else "LIVE"

        print("\n" + "=" * 60)
        print(f"PASSWORD CHANGE MODE - {mode_text}")
        print("=" * 60)

        # Get device
        print("\nSelect device:")
        device_list = list(devices.keys())
        for i, name in enumerate(device_list, 1):
            print(f"  {i}. {name} ({devices[name]})")

        device_choice = input("\nEnter device number: ").strip()
        try:
            device_idx = int(device_choice) - 1
            device_name = device_list[device_idx]
            device_ip = devices[device_name]
        except (ValueError, IndexError):
            print("Invalid device selection!")
            return

        print(f"\nSelected: {device_name} ({device_ip})")

        # Get credentials
        print("\nEnter admin credentials (for connecting to device):")
        admin_username = input("Admin username: ").strip()
        admin_password = getpass.getpass("Admin password: ")

        # Get target user
        print("\nEnter target user whose password will be changed:")
        target_user = input("Target username: ").strip()

        # Get new password
        print("\nEnter new password for target user:")
        new_password = getpass.getpass("New password: ")
        new_password_confirm = getpass.getpass("Confirm new password: ")

        if new_password != new_password_confirm:
            print("\nERROR: Passwords do not match!")
            return

        # Confirm action
        print("\n" + "=" * 60)
        print("CONFIRMATION")
        print("=" * 60)
        print(f"Device: {device_name} ({device_ip})")
        print(f"Target user: {target_user}")
        print(f"Mode: {mode_text}")
        print()

        if dry_run:
            confirm = input("Proceed with DRY RUN? (yes/no): ").strip().lower()
        else:
            print("⚠️  WARNING: This will COMMIT the password change!")
            confirm = input("Type 'YES' to proceed: ").strip()

        if (dry_run and confirm == "yes") or (not dry_run and confirm == "YES"):
            print("\nProceeding with password change...")
            print("-" * 60)

            success, message, verified, hostname = change_user_password(
                device_ip, admin_username, admin_password,
                target_user, new_password, dry_run, verify=True
            )

            # Log to CSV
            operation = "DRY_RUN" if dry_run else "PASSWORD_CHANGE"
            status = "SUCCESS" if success else "FAILED"
            verified_str = "YES" if verified else ("NO" if not dry_run and success else "N/A")

            log_to_csv(
                device_ip, hostname, target_user, admin_username,
                operation, status, verified_str, message
            )

            print("\n" + "=" * 60)
            hostname_display = hostname if hostname else "Unknown"
            if success:
                print("✓ SUCCESS")
                print(f"Device: {hostname_display} ({device_ip})")
                if verified:
                    print("✓ PASSWORD VERIFIED")
                elif not dry_run:
                    print("⚠ PASSWORD NOT VERIFIED")
            else:
                print("✗ FAILED")
                print(f"Device: {hostname_display} ({device_ip})")
            print("=" * 60)
            print(message)
            print()

            if success and not dry_run:
                if verified:
                    print("✓ Password has been verified and is working!")
                else:
                    print("⚠️  WARNING: Password verification failed!")
                    print("   Please manually test the new password:")
                    print(f"   Try: ssh {target_user}@{device_ip}")

            print(f"\n📝 Operation logged to: {CSV_LOG_FILE}")
        else:
            print("\nOperation cancelled.")

    elif mode == "4":
        # Bulk password change mode
        print("\n" + "=" * 60)
        print("BULK PASSWORD CHANGE MODE")
        print("=" * 60)
        print()

        # Get device list file
        device_file = input("Enter device list file path (one IP per line): ").strip()

        if not device_file:
            print("No file specified!")
            return

        # Load devices
        device_list = load_device_list(device_file)

        if not device_list:
            print("No devices loaded. Exiting.")
            return

        print(f"\nLoaded {len(device_list)} devices from {device_file}")
        print("\nDevices to process:")
        for i, ip in enumerate(device_list, 1):
            print(f"  {i}. {ip}")

        # Get credentials
        print("\nEnter admin credentials (for connecting to devices):")
        admin_username = input("Admin username: ").strip()
        admin_password = getpass.getpass("Admin password: ")

        # Pre-flight connectivity check
        print("\nPerforming pre-flight connectivity check...")
        reachable, unreachable = preflight_check(device_list, admin_username, admin_password)

        if not reachable:
            print("\n✗ No devices are reachable. Cannot proceed.")
            return

        if unreachable:
            print(f"\n⚠️  Warning: {len(unreachable)} device(s) are unreachable.")
            proceed = input("Continue with reachable devices only? (yes/no): ").strip().lower()
            if proceed != "yes":
                print("Operation cancelled.")
                return
            # Update device list to only include reachable devices
            device_list = [d['ip'] for d in reachable]

        # Get target user
        print("\nEnter target user whose password will be changed:")
        target_user = input("Target username: ").strip()

        # Get new password
        print("\nEnter new password for target user:")
        new_password = getpass.getpass("New password: ")
        new_password_confirm = getpass.getpass("Confirm new password: ")

        if new_password != new_password_confirm:
            print("\nERROR: Passwords do not match!")
            return

        # Choose dry run or live
        print("\nSelect operation mode:")
        print("  1. DRY RUN (test without committing)")
        print("  2. LIVE (commit changes)")
        bulk_mode = input("Enter choice (1/2): ").strip()

        dry_run = (bulk_mode == "1")
        mode_text = "DRY RUN" if dry_run else "LIVE"

        # Confirm action
        print("\n" + "=" * 60)
        print("CONFIRMATION")
        print("=" * 60)
        print(f"Devices:     {len(device_list)} devices")
        print(f"Target user: {target_user}")
        print(f"Mode:        {mode_text}")
        print()

        if dry_run:
            confirm = input("Proceed with BULK DRY RUN? (yes/no): ").strip().lower()
        else:
            print("⚠️  WARNING: This will COMMIT password changes on ALL devices!")
            confirm = input("Type 'YES' to proceed: ").strip()

        if (dry_run and confirm == "yes") or (not dry_run and confirm == "YES"):
            print("\nProceeding with bulk password change...")

            results = bulk_password_change(
                device_list, admin_username, admin_password,
                target_user, new_password, dry_run
            )

            # Display final summary
            print("\n" + "=" * 60)
            print("BULK OPERATION COMPLETE")
            print("=" * 60)
            print(f"Total devices:  {results['total']}")
            print(f"Successful:     {len(results['successful'])} ({len(results['successful'])/results['total']*100:.1f}%)")
            print(f"Failed:         {len(results['failed'])} ({len(results['failed'])/results['total']*100:.1f}%)")

            if not dry_run:
                print(f"Verified:       {len(results['verified'])}")
                print(f"Unverified:     {len(results['unverified'])}")

            print("=" * 60)

            if results['successful']:
                print("\n✓ Successful devices:")
                for device in results['successful']:
                    hostname_display = device['hostname'] if device['hostname'] else "Unknown"
                    print(f"  - {hostname_display} ({device['ip']})")

            if results['failed']:
                print("\n✗ Failed devices:")
                for device in results['failed']:
                    hostname_display = device['hostname'] if device['hostname'] else "Unknown"
                    print(f"  - {hostname_display} ({device['ip']})")
                    print(f"    Error: {device['error']}")

            if not dry_run and results['unverified']:
                print("\n⚠️  Unverified devices (password changed but verification failed):")
                for device in results['unverified']:
                    hostname_display = device['hostname'] if device['hostname'] else "Unknown"
                    print(f"  - {hostname_display} ({device['ip']})")
                    print(f"    Please manually verify: ssh {target_user}@{device['ip']}")

            print(f"\n📝 All operations logged to: {CSV_LOG_FILE}")
        else:
            print("\nOperation cancelled.")

    elif mode == "5":
        # View summary report - shows statistics and recent operations from CSV log
        generate_summary_report()

    else:
        print("Invalid choice!")  # User entered something other than 1-5


# This is the standard Python way to run the main function when script is executed
# If you import this file as a module, main() won't run automatically
# If you run this file directly (python juniper_password_change.py), main() will run
if __name__ == "__main__":
    main()  # Start the script

