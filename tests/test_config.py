import tomllib
from pathlib import Path


def test_server_port_and_address_are_left_to_the_host():
    """Pinning these breaks hosts such as Streamlit Cloud, whose health check uses port 8501."""
    config = Path(__file__).resolve().parent.parent / ".streamlit" / "config.toml"
    server = tomllib.loads(config.read_text(encoding="utf-8")).get("server", {})
    assert not {"port", "address"} & server.keys()
