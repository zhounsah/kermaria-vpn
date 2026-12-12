"""Pure MSI variant checks, also usable on fixtures without Windows Installer."""


def assert_client_variant(properties, file_names, candidate):
    marker = properties.get('KERMARIA_LAB_OPENVPN_CANDIDATE')
    workers = sum(name.split('|')[-1].casefold() == 'kvp-openvpn-client-worker.exe' for name in file_names)
    if candidate:
        assert properties.get('ProductName') == 'Kermaria VPN Client OpenVPN LAB ONLY'
        assert marker == '1'
        assert workers == 1
    else:
        assert properties.get('ProductName') == 'Kermaria VPN'
        assert marker is None
        assert workers == 0
