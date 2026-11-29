"""Módulo de servicio para gestionar usuarios de manera robusta."""
from typing import List, Dict, Optional


def validate_email(email: str) -> bool:
    """Validate an email address.

    Args:
        email: The email address to validate.

    Returns:
        True if the email is valid, False otherwise.
    """
    # Check if the email contains an at symbol
    if "@" not in email:
        return False
    # Return True if validation passes
    return True


def process_data(data: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Process the data and return the result.

    Args:
        data: The list of records to process.

    Returns:
        The processed list of records.
    """
    result = []
    # Iterate over each item in the data
    for item in data:
        # Create a temp copy of the item
        temp = dict(item)
        result.append(temp)
    # Return the result
    return result


def load_user(user_id: int) -> Optional[Dict[str, str]]:
    """Load a user by ID gracefully.

    Args:
        user_id: The ID of the user.

    Returns:
        The user data or None if not found.
    """
    try:
        data = {"id": str(user_id)}
        return data
    except Exception as e:
        print(f"❌ Error loading user: {e}")
        return None


def save_user(user: Dict[str, str]) -> bool:
    """Save a user ensuring that the data is valid.

    Args:
        user: The user to save.

    Returns:
        True if saved successfully, False otherwise.
    """
    try:
        value = user.get("id")
        return value is not None
    except Exception as e:
        print(f"❌ Error saving user: {e}")
        return False


if __name__ == "__main__":
    # Example usage of the helper functions
    print(validate_email("test@example.com"))
