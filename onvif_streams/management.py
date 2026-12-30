from __future__ import annotations
from .common import *
from .common import (
    OnvifError,
    aslist,
    g,
    rehost,
    txt,
)

# --------------------------------------------------------------------------
# Device management : inventaire et configuration (ONVIF Device Management)
# --------------------------------------------------------------------------
def _xml(tag, value):
    return f"<{tag}>{escape(str(value))}</{tag}>"


def _host_xml(host):
    """Construit un tt:NetworkHost ONVIF à partir d'une IPv4/IPv6 ou d'un DNS."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host):
            raise ValueError(f"serveur NTP invalide : {host!r}")
        kind, field = "DNS", "DNSname"
    else:
        kind, field = ("IPv4", "IPv4Address") if ip.version == 4 else ("IPv6", "IPv6Address")
    return f"<tds:NTPManual><tt:Type>{kind}</tt:Type>{_xml('tt:'+field, host)}</tds:NTPManual>"


def _first_dict(value):
    vals = [v for v in aslist(value) if isinstance(v, dict)]
    return vals[0] if vals else None


def _bool_text(value):
    return "true" if str(value).lower() in ("true", "1", "yes", "on") else "false"


def _flatten(value, prefix="", limit=180):
    """Aplati les structures XML en lignes lisibles, sans exposer de secrets."""
    out = []
    if isinstance(value, dict):
        for k, v in value.items():
            if k.startswith("@") or k == "#text":
                key = f"{prefix}.{k}" if prefix else k
                out.extend(_flatten(v, key, limit))
            else:
                key = f"{prefix}.{k}" if prefix else k
                out.extend(_flatten(v, key, limit))
    elif isinstance(value, list):
        for i, v in enumerate(value[:20]):
            out.extend(_flatten(v, f"{prefix}[{i}]", limit))
        if len(value) > 20:
            out.append((prefix, f"… {len(value)-20} éléments supplémentaires"))
    else:
        val = str(value)
        out.append((prefix, val[:limit] + ("…" if len(val) > limit else "")))
    return out


def _service_inventory(cl, device_url, services, rows, raw):
    """Inventorie les réglages des services ONVIF annoncés par l'appareil."""
    service_specs = {
        "http://www.onvif.org/ver10/media/wsdl": ("Media1", "trt", [
            ("Profils média", "GetProfiles", ""),
            ("Sources vidéo", "GetVideoSources", ""),
            ("Sources audio", "GetAudioSources", ""),
            ("Configurations encodeur vidéo", "GetVideoEncoderConfigurations", ""),
            ("Configurations encodeur audio", "GetAudioEncoderConfigurations", ""),
            ("Configurations source vidéo", "GetVideoSourceConfigurations", ""),
            ("Configurations source audio", "GetAudioSourceConfigurations", ""),
        ]),
        "http://www.onvif.org/ver20/media/wsdl": ("Media2", "tr2", [
            ("Profils média", "GetProfiles", "<tr2:Type>All</tr2:Type>"),
            ("Sources vidéo", "GetVideoSources", ""),
            ("Sources audio", "GetAudioSources", ""),
            ("Configurations encodeur vidéo", "GetVideoEncoderConfigurations", ""),
            ("Configurations encodeur audio", "GetAudioEncoderConfigurations", ""),
        ]),
        "http://www.onvif.org/ver20/imaging/wsdl": ("Imaging", "timg", []),
        "http://www.onvif.org/ver20/ptz/wsdl": ("PTZ", "tptz", [
            ("Nœuds PTZ", "GetNodes", ""),
            ("Configurations PTZ", "GetConfigurations", ""),
        ]),
        "http://www.onvif.org/ver10/events/wsdl": ("Événements", "tev", [
            ("Propriétés événements", "GetEventProperties", ""),
        ]),
        "http://www.onvif.org/ver10/recording/wsdl": ("Enregistrement", "trc", [
            ("Configurations enregistrement", "GetRecordings", ""),
        ]),
        "http://www.onvif.org/ver10/deviceIO/wsdl": ("Entrées/sorties", "tdio", [
            ("Entrées numériques", "GetDigitalInputs", ""),
            ("Relais", "GetRelayOutputs", ""),
        ]),
    }
    for namespace, spec in service_specs.items():
        if namespace not in services:
            continue
        label, svc, checks = spec
        endpoint = services[namespace]["xaddr"]
        for setting, op, inner in checks:
            try:
                data = cl.call(endpoint, svc, op, inner)
                raw[f"{svc}_{op}"] = data
                val = "; ".join(f"{k}={v}" for k, v in _flatten(data)[:60]) or "réponse vide"
                rows.append({"setting": f"{label} — {setting}", "operation": op,
                             "status": "lisible", "value": val,
                             "write_operation": _service_write_hint(svc, op)})
            except OnvifError as exc:
                rows.append({"setting": f"{label} — {setting}", "operation": op,
                             "status": "non disponible / refusé", "value": str(exc),
                             "write_operation": _service_write_hint(svc, op)})

        # Les options dépendent souvent d'un token. On les interroge pour chaque
        # source, configuration ou profil réellement annoncé, sans supposer de token.
        if svc == "trt":
            profiles = raw.get("trt_GetProfiles", {}).get("Profiles", [])
            for profile in aslist(profiles):
                token = g(profile, "VideoEncoderConfiguration", "@token")
                if token:
                    op = "GetVideoEncoderConfigurationOptions"
                    try:
                        data = cl.call(endpoint, svc, op,
                                       f"<trt:ConfigurationToken>{escape(str(token))}</trt:ConfigurationToken>")
                        raw[f"trt_{op}_{token}"] = data
                        rows.append({"setting": f"Media1 — Options encodeur ({token})",
                                     "operation": op, "status": "options lues",
                                     "value": "; ".join(f"{k}={v}" for k, v in _flatten(data)[:60]),
                                     "write_operation": "SetVideoEncoderConfiguration"})
                    except OnvifError as exc:
                        rows.append({"setting": f"Media1 — Options encodeur ({token})",
                                     "operation": op, "status": "non disponible / refusé",
                                     "value": str(exc), "write_operation": "SetVideoEncoderConfiguration"})
        elif svc == "tr2":
            profiles = raw.get("tr2_GetProfiles", {}).get("Profiles", [])
            for profile in aslist(profiles):
                token = g(profile, "Configurations", "VideoEncoder", "@token")
                if token:
                    op = "GetVideoEncoderConfigurationOptions"
                    try:
                        data = cl.call(endpoint, svc, op,
                                       f"<tr2:ConfigurationToken>{escape(str(token))}</tr2:ConfigurationToken>")
                        raw[f"tr2_{op}_{token}"] = data
                        rows.append({"setting": f"Media2 — Options encodeur ({token})",
                                     "operation": op, "status": "options lues",
                                     "value": "; ".join(f"{k}={v}" for k, v in _flatten(data)[:60]),
                                     "write_operation": "SetVideoEncoderConfiguration"})
                    except OnvifError as exc:
                        rows.append({"setting": f"Media2 — Options encodeur ({token})",
                                     "operation": op, "status": "non disponible / refusé",
                                     "value": str(exc), "write_operation": "SetVideoEncoderConfiguration"})
        if svc in ("trt", "tr2"):
            # Options supplémentaires par token de configuration (audio et sources).
            option_specs = [
                ("AudioEncoderConfigurations", "GetAudioEncoderConfigurationOptions", "AudioEncoderConfiguration", "SetAudioEncoderConfiguration"),
                ("VideoSourceConfigurations", "GetVideoSourceConfigurationOptions", "VideoSourceConfiguration", "SetVideoSourceConfiguration"),
                ("AudioSourceConfigurations", "GetAudioSourceConfigurationOptions", "AudioSourceConfiguration", "SetAudioSourceConfiguration"),
            ]
            for collection, option_op, _singular, write_op in option_specs:
                config_data = raw.get(f"{svc}_Get{collection}", {})
                configs = aslist(config_data.get("Configurations"))
                for config in configs:
                    token = g(config, "@token") if isinstance(config, dict) else None
                    if not token:
                        continue
                    token_tag = "ConfigurationToken"
                    try:
                        data = cl.call(endpoint, svc, option_op,
                                       f"<{svc}:{token_tag}>{escape(str(token))}</{svc}:{token_tag}>")
                        raw[f"{svc}_{option_op}_{token}"] = data
                        rows.append({"setting": f"{label} — Options {collection} ({token})",
                                     "operation": option_op, "status": "options lues",
                                     "value": "; ".join(f"{k}={v}" for k, v in _flatten(data)[:60]),
                                     "write_operation": write_op})
                    except OnvifError as exc:
                        rows.append({"setting": f"{label} — Options {collection} ({token})",
                                     "operation": option_op, "status": "non disponible / refusé",
                                     "value": str(exc), "write_operation": write_op})
        elif svc == "timg":
            # GetVideoSources du service Media fournit les tokens à interroger.
            source_tokens = []
            for key in ("trt_GetVideoSources", "tr2_GetVideoSources"):
                source_tokens.extend(
                    g(x, "@token") for x in aslist(raw.get(key, {}).get("VideoSources"))
                    if isinstance(x, dict) and g(x, "@token")
                )
            for token in dict.fromkeys(source_tokens):
                for op in ("GetImagingSettings", "GetOptions"):
                    try:
                        data = cl.call(endpoint, "timg", op,
                                       f"<timg:VideoSourceToken>{escape(str(token))}</timg:VideoSourceToken>")
                        raw[f"timg_{op}_{token}"] = data
                        rows.append({"setting": f"Imaging — {op} ({token})",
                                     "operation": op, "status": "lisible",
                                     "value": "; ".join(f"{k}={v}" for k, v in _flatten(data)[:60]),
                                     "write_operation": "SetImagingSettings" if op == "GetImagingSettings"
                                     else "options de SetImagingSettings"})
                    except OnvifError as exc:
                        rows.append({"setting": f"Imaging — {op} ({token})",
                                     "operation": op, "status": "non disponible / refusé",
                                     "value": str(exc),
                                     "write_operation": "SetImagingSettings" if op == "GetImagingSettings"
                                     else "options de SetImagingSettings"})
        elif svc == "tptz":
            configs = aslist(raw.get("tptz_GetConfigurations", {}).get("PTZConfiguration"))
            for config in configs:
                token = g(config, "@token")
                if not token:
                    continue
                try:
                    data = cl.call(endpoint, "tptz", "GetConfigurationOptions",
                                   f"<tptz:ConfigurationToken>{escape(str(token))}</tptz:ConfigurationToken>")
                    raw[f"tptz_GetConfigurationOptions_{token}"] = data
                    rows.append({"setting": f"PTZ — Options configuration ({token})",
                                 "operation": "GetConfigurationOptions", "status": "options lues",
                                 "value": "; ".join(f"{k}={v}" for k, v in _flatten(data)[:60]),
                                 "write_operation": "SetConfiguration / ContinuousMove / AbsoluteMove"})
                except OnvifError as exc:
                    rows.append({"setting": f"PTZ — Options configuration ({token})",
                                 "operation": "GetConfigurationOptions", "status": "non disponible / refusé",
                                 "value": str(exc), "write_operation": "SetConfiguration"})


def _service_write_hint(service, operation):
    hints = {
        ("trt", "GetProfiles"): "AddVideoEncoderConfiguration / RemoveVideoEncoderConfiguration",
        ("trt", "GetVideoEncoderConfigurations"): "SetVideoEncoderConfiguration",
        ("trt", "GetAudioEncoderConfigurations"): "SetAudioEncoderConfiguration",
        ("trt", "GetVideoSourceConfigurations"): "SetVideoSourceConfiguration",
        ("trt", "GetAudioSourceConfigurations"): "SetAudioSourceConfiguration",
        ("tr2", "GetProfiles"): "AddConfiguration / RemoveConfiguration",
        ("tr2", "GetVideoEncoderConfigurations"): "SetVideoEncoderConfiguration",
        ("timg", "GetImagingSettings"): "SetImagingSettings",
        ("tptz", "GetConfigurations"): "SetConfiguration",
        ("tdio", "GetRelayOutputs"): "SetRelayOutputState",
        ("trc", "GetRecordings"): "Add / DeleteRecording",
    }
    return hints.get((service, operation), "lecture seule ou écriture selon service/firmware")


def configuration_inventory(cl, device_url):
    """Inventorie les réglages ONVIF lisibles et les options configurables exposées."""
    rows, raw, services = [], {}, {}
    checks = [
        ("Informations appareil", "GetDeviceInformation"),
        ("Date/heure", "GetSystemDateAndTime"),
        ("NTP", "GetNTP"),
        ("Interfaces réseau", "GetNetworkInterfaces"),
        ("Protocoles réseau", "GetNetworkProtocols"),
        ("Passerelle", "GetNetworkDefaultGateway"),
        ("DNS", "GetDNS"),
        ("Nom d'hôte", "GetHostname"),
        ("Découverte WS", "GetDiscoveryMode"),
        ("DNS dynamique", "GetDynamicDNS"),
        ("Zéro configuration", "GetZeroConfiguration"),
        ("Filtre IP", "GetIPAddressFilter"),
        ("Utilisateurs", "GetUsers"),
        ("Scopes", "GetScopes"),
    ]
    for label, op in checks:
        try:
            data = cl.call(device_url, "tds", op)
            raw[op] = data
            if op == "GetUsers":
                users = aslist(data.get("User"))
                value = ", ".join(str(txt(g(u, "Username", default="?"))) +
                                   (f" ({txt(g(u, 'UserLevel'))})" if g(u, "UserLevel") else "")
                                   for u in users if isinstance(u, dict)) or "aucun / non communiqué"
            else:
                value = "; ".join(f"{k}={v}" for k, v in _flatten(data)[:60]) or "réponse vide"
            rows.append({"setting": label, "operation": op, "status": "lisible",
                         "value": value, "write_operation": _write_operation(op)})
        except OnvifError as exc:
            rows.append({"setting": label, "operation": op, "status": "non disponible / refusé",
                         "value": str(exc), "write_operation": _write_operation(op)})
    try:
        service_data = cl.call(device_url, "tds", "GetServices",
                               "<tds:IncludeCapability>true</tds:IncludeCapability>")
        raw["GetServices"] = service_data
        for service in aslist(service_data.get("Service")):
            if isinstance(service, dict):
                ns = txt(service.get("Namespace"))
                xaddr = txt(service.get("XAddr"))
                if ns and xaddr:
                    services[ns] = {"xaddr": rehost(xaddr, urllib.parse.urlsplit(device_url).hostname),
                                    "version": f"{g(service, 'Version', 'Major', default='?')}."
                                               f"{g(service, 'Version', 'Minor', default='?')}"}
        rows.append({"setting": "Services ONVIF annoncés", "operation": "GetServices",
                     "status": "lisible" if services else "aucun service annoncé",
                     "value": ", ".join(f"{k.rsplit('/', 2)[-2]} v{v['version']}" for k, v in services.items()),
                     "write_operation": "dépend de chaque service"})
    except OnvifError as exc:
        rows.append({"setting": "Services ONVIF annoncés", "operation": "GetServices",
                     "status": "non disponible / refusé", "value": str(exc),
                     "write_operation": "dépend de chaque service"})
    if not services:
        try:
            caps = cl.call(device_url, "tds", "GetCapabilities", "<tds:Category>All</tds:Category>")
            raw["GetCapabilities"] = caps
            cap_map = {
                "Media": ("http://www.onvif.org/ver10/media/wsdl", "trt"),
                "Imaging": ("http://www.onvif.org/ver20/imaging/wsdl", "timg"),
                "PTZ": ("http://www.onvif.org/ver20/ptz/wsdl", "tptz"),
                "Events": ("http://www.onvif.org/ver10/events/wsdl", "tev"),
                "DeviceIO": ("http://www.onvif.org/ver10/deviceIO/wsdl", "tdio"),
            }
            for key, (namespace, _svc) in cap_map.items():
                xaddr = txt(g(caps, "Capabilities", key, "XAddr"))
                if xaddr:
                    services[namespace] = {"xaddr": rehost(xaddr, urllib.parse.urlsplit(device_url).hostname),
                                            "version": "capabilities"}
        except OnvifError as exc:
            rows.append({"setting": "Capacités ONVIF", "operation": "GetCapabilities",
                         "status": "non disponible / refusé", "value": str(exc),
                         "write_operation": "lecture seule"})
    _service_inventory(cl, device_url, services, rows, raw)
    return {
        "rows": rows,
        "services": services,
        "raw": raw,
        "note": ("Inventaire des opérations de lecture et des options annoncées par cet appareil. "
                 "ONVIF ne possède pas de méthode universelle listant toutes les commandes Set*. "
                 "Une opération de lecture réussie ne garantit pas les droits d'écriture. "
                 "Les fonctions constructeur/propriétaires peuvent ne pas être visibles via ONVIF.")
    }


def _write_operation(read_op):
    return {
        "GetNTP": "SetNTP / SetSystemDateAndTime",
        "GetNetworkInterfaces": "SetNetworkInterfaces",
        "GetNetworkProtocols": "SetNetworkProtocols",
        "GetNetworkDefaultGateway": "SetNetworkDefaultGateway",
        "GetDNS": "SetDNS",
        "GetHostname": "SetHostname",
        "GetDiscoveryMode": "SetDiscoveryMode",
        "GetDynamicDNS": "SetDynamicDNS",
        "GetZeroConfiguration": "SetZeroConfiguration",
        "GetIPAddressFilter": "SetIPAddressFilter",
        "GetUsers": "SetUser / CreateUsers / DeleteUsers",
        "GetSystemDateAndTime": "SetSystemDateAndTime",
    }.get(read_op, "lecture seule / dépend du service")


def configure_ntp(cl, device_url, servers, from_dhcp=False, activate=True):
    if not from_dhcp and not servers:
        raise ValueError("indiquer au moins un serveur avec --ntp, ou utiliser --ntp-dhcp")
    hosts = "".join(_host_xml(x) for x in servers)
    inner = f"<tds:FromDHCP>{_bool_text(from_dhcp)}</tds:FromDHCP>" + hosts
    cl.call(device_url, "tds", "SetNTP", inner)
    if activate:
        # Préserver le fuseau et l'état DST actuels : les écraser à false
        # lors d'une simple configuration NTP serait une modification surprise.
        current = cl.call(device_url, "tds", "GetSystemDateAndTime")
        sdt = current.get("SystemDateAndTime", {})
        dst = _bool_text(g(sdt, "DaylightSavings", default=False))
        timezone = txt(g(sdt, "TimeZone", "TZ"))
        extra_tz = ("<tds:TimeZone>" + _xml("tt:TZ", timezone) + "</tds:TimeZone>") if timezone else ""
        cl.call(device_url, "tds", "SetSystemDateAndTime",
                f"<tds:DateTimeType>NTP</tds:DateTimeType><tds:DaylightSavings>{dst}</tds:DaylightSavings>{extra_tz}")


def configure_ipv4(cl, device_url, address, gateway=None):
    """address='dhcp' ou IPv4/prefix. Préserve les autres paramètres d'interface."""
    gw = None
    if gateway:
        gw = ipaddress.ip_address(gateway)
        if gw.version != 4:
            raise ValueError("la passerelle doit être une adresse IPv4")
    data = cl.call(device_url, "tds", "GetNetworkInterfaces")
    interfaces = [x for x in aslist(data.get("NetworkInterfaces")) if isinstance(x, dict)]
    selected = next((x for x in interfaces if g(x, "IPv4", "Enabled") is not None), None)
    if not selected or not selected.get("@token"):
        raise OnvifError("aucune interface IPv4 ONVIF configurable n'a été trouvée")
    token = selected["@token"]
    if address.lower() == "dhcp":
        config = "<tt:DHCP>true</tt:DHCP>"
    else:
        try:
            iface = ipaddress.ip_interface(address)
        except ValueError as exc:
            raise ValueError("adresse statique attendue au format IPv4/prefixe, ex. 192.168.1.20/24") from exc
        if iface.version != 4:
            raise ValueError("seule une adresse IPv4 est prise en charge par cette commande")
        config = ("<tt:DHCP>false</tt:DHCP><tt:Manual>"
                  f"<tt:Address>{iface.ip}</tt:Address><tt:PrefixLength>{iface.network.prefixlen}</tt:PrefixLength>"
                  "</tt:Manual>")
    inner = (f"<tds:InterfaceToken>{escape(token)}</tds:InterfaceToken>"
             f"<tds:NetworkInterface><tt:Enabled>{_bool_text(g(selected, 'Enabled', default=True))}</tt:Enabled>"
             f"<tt:IPv4><tt:Enabled>{_bool_text(g(selected, 'IPv4', 'Enabled', default=True))}</tt:Enabled>"
             f"<tt:Config>{config}</tt:Config></tt:IPv4></tds:NetworkInterface>")
    result = cl.call(device_url, "tds", "SetNetworkInterfaces", inner)
    if gw:
        cl.call(device_url, "tds", "SetNetworkDefaultGateway", f"<tds:IPv4Address>{gw}</tds:IPv4Address>")
    return g(result, "RebootNeeded", default="inconnu")


def configure_gateway(cl, device_url, gateway):
    gw = ipaddress.ip_address(gateway)
    tag = "IPv4Address" if gw.version == 4 else "IPv6Address"
    cl.call(device_url, "tds", "SetNetworkDefaultGateway",
            f"<tds:{tag}>{gw}</tds:{tag}>")


def configure_hostname(cl, device_url, hostname):
    hostname = hostname.strip()
    if not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", hostname):
        raise ValueError("nom d'hôte invalide")
    cl.call(device_url, "tds", "SetHostname", _xml("tds:Name", hostname))


def configure_dns(cl, device_url, servers, from_dhcp=False):
    if not from_dhcp and not servers:
        raise ValueError("indiquer au moins un DNS avec --set-dns, ou utiliser --dns-dhcp")
    hosts = []
    for host in servers:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", host):
                raise ValueError(f"serveur DNS invalide : {host!r}")
            kind, field = "DNS", "DNSname"
        else:
            kind, field = ("IPv4", "IPv4Address") if ip.version == 4 else ("IPv6", "IPv6Address")
        hosts.append(f"<tds:DNSManual><tt:Type>{kind}</tt:Type>{_xml('tt:'+field, host)}</tds:DNSManual>")
    inner = f"<tds:FromDHCP>{_bool_text(from_dhcp)}</tds:FromDHCP>" + "".join(hosts)
    cl.call(device_url, "tds", "SetDNS", inner)


def change_onvif_password(cl, device_url, username, new_password):
    if not new_password or len(new_password) < 8:
        raise ValueError("le nouveau mot de passe doit comporter au moins 8 caractères")
    data = cl.call(device_url, "tds", "GetUsers")
    users = [u for u in aslist(data.get("User")) if isinstance(u, dict)]
    current = next((u for u in users if txt(u.get("Username")) == username), None)
    if current is None:
        raise OnvifError(f"utilisateur ONVIF {username!r} introuvable ou non visible")
    level = txt(current.get("UserLevel")) or "Administrator"
    inner = ("<tds:User>" + _xml("tt:Username", username) + _xml("tt:Password", new_password) +
             _xml("tt:UserLevel", level) + "</tds:User>")
    cl.call(device_url, "tds", "SetUser", inner)


def factory_reset(cl, device_url, mode):
    if mode not in ("Hard", "Soft"):
        raise ValueError("mode de réinitialisation invalide")
    cl.call(device_url, "tds", "SetSystemFactoryDefault", f"<tds:FactoryDefault>{mode}</tds:FactoryDefault>")


def render_configuration_table(inventory):
    """Tableau lisible en terminal avec cellules multilignes."""
    headers = ("Paramètre", "Lecture", "Écriture / action", "Valeur / options")
    widths = (27, 22, 34, 64)
    lines = [" | ".join(h.ljust(w) for h, w in zip(headers, widths)),
             "-+-".join("-" * w for w in widths)]
    for row in inventory["rows"]:
        cells = [str(row.get(k, "")) for k in ("setting", "status", "write_operation", "value")]
        wrapped = [
            textwrap.wrap(c, width=w, break_long_words=True, break_on_hyphens=False) or [""]
            for c, w in zip(cells, widths)
        ]
        for i in range(max(map(len, wrapped))):
            lines.append(" | ".join((wrapped[j][i] if i < len(wrapped[j]) else "").ljust(widths[j])
                                    for j in range(4)))
    lines += ["", inventory["note"]]
    return "\n".join(lines)


