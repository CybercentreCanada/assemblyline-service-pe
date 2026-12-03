import csv
import json
import os
import shutil

from assemblyline.common.path import strip_path_inclusion
from assemblyline_v4_service.updater.updater import ServiceUpdater

from pe.pe import identify_cert_list_format


def count_cscb_json_entries(file_path) -> int:
    """Count entries in a CSCB list fetched from the MalwareBazaar API (query=get_cscb).

    Returns:
        int: The number of entries holding a serial number or a thumbprint.

    Raises:
        ValueError: When the API response reports an unsuccessful query status.
    """
    with open(file_path, "r") as f:
        data = json.load(f)
    if isinstance(data, dict):
        if data.get("query_status") not in (None, "ok"):
            raise ValueError(f"MalwareBazaar API error: {data.get('query_status')}")
        data = data.get("data", [])
    return len([entry for entry in data if entry.get("serial_number") or entry.get("thumbprint")])


def count_cscb_csv_entries(file_path) -> int:
    """Count entries in a legacy CSCB CSV export.

    Returns:
        int: The number of data rows, excluding comments and the column header.
    """
    with open(file_path, "r", newline="") as csvfile:
        return len(
            [row for row in csv.reader(csvfile) if row and not row[0].startswith("#") and row[0] != "time_stamp_utc"]
        )


def count_certgraveyard_csv_entries(file_path) -> int:
    """Count entries in a CertGraveyard (certgraveyard.org) revocation list CSV.

    Returns:
        int: The number of data rows.

    Raises:
        ValueError: When a required column is missing from the header.
    """
    with open(file_path, "r") as csvfile:
        reader = csv.reader(csvfile)
        headers = next(reader)
        for required in ("Serial", "Thumbprint", "Malware"):
            if required not in headers:
                raise ValueError(f"Missing column {required}")
        return len([row for row in reader if row and not row[0].startswith("#")])


class PeUpdateServer(ServiceUpdater):
    def import_update(self, files_sha256, source_name: str, *args, **kwargs) -> None:
        if not files_sha256:
            # Nothing valid was downloaded; the previous data of this source keeps being served.
            # Point the administrator at an unconfigured authentication header if there is one.
            source_config = [x for x in self._service.update_config.sources if x["name"] == source_name][0]
            for header in source_config.headers:
                if "<REPLACE_ME>" in header.value:
                    raise Exception(
                        f"<REPLACE_ME> token found in the {header.name} header of source {source_name}. "
                        "Make sure to replace it with your own API key."
                    )
            raise Exception("No valid file found. Source fetch probably failed.")

        # Replace the previous data of this source with the newly downloaded files
        output_dir = os.path.join(self.latest_updates_dir, strip_path_inclusion(source_name, self.latest_updates_dir))
        shutil.rmtree(output_dir, ignore_errors=True)
        os.makedirs(output_dir)
        for file_path, _ in files_sha256:
            self.log.info(f"Adding {file_path} to update of source {source_name}")
            shutil.copy(file_path, os.path.join(output_dir, os.path.basename(file_path)))

    def is_valid(self, file_path) -> bool:
        """Check that a downloaded file parses as one of the known certificate blocklist formats.

        Returns:
            bool: True when the file parses and contains at least one entry.
        """
        file_format = identify_cert_list_format(file_path)
        try:
            if file_format == "cscb_json":
                return count_cscb_json_entries(file_path) > 0
            if file_format == "cscb_csv":
                return count_cscb_csv_entries(file_path) > 0
            if file_format == "certgraveyard_csv":
                return count_certgraveyard_csv_entries(file_path) > 0
        except Exception as e:
            self.log.warning(f"{file_path} is not a valid certificate blocklist: {e}")
            return False

        self.log.warning(f"{file_path} is not a recognized certificate blocklist format")
        return False


if __name__ == "__main__":
    with PeUpdateServer() as server:
        server.serve_forever()
