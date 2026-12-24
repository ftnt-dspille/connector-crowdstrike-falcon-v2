"""What the connector needs from FortiSOAR itself."""
import os
import uuid


def save_file(name, content, description):
    """Store bytes as a FortiSOAR attachment and return its record."""
    from connectors.cyops_utilities.builtins import upload_file_to_cyops
    from django.conf import settings
    path = os.path.join(settings.TMP_FILE_ROOT, uuid.uuid4().hex)
    with open(path, 'wb') as handle:
        handle.write(content)
    try:
        return upload_file_to_cyops(file_path=path, filename=name, name=name, description=description, create_attachment=True)
    finally:
        if os.path.exists(path):
            os.remove(path)
