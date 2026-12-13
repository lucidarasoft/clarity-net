<!-- ClarityNet by LucidaraSoft (https://lucidarasoft.com) | Author: Oshan Pitigala | SPDX-License-Identifier: Apache-2.0 -->
# ClarityNet

ClarityNet shows every device on your network in a live dashboard, with names, who is home, insights and alerts.

## Install

1. In Home Assistant, open **Settings > Add-ons > Add-on store**, then the menu (three dots) > **Repositories**.
2. Add `https://github.com/lucidarasoft/clarity-net#home-assistant` and close the window.
3. Find **ClarityNet** in the store, choose **Install**, then **Start**.
4. Turn on **Show in sidebar** and open **ClarityNet** in the sidebar.

Inside Home Assistant, you need no ClarityNet password, because Home Assistant has already signed you in. Only
administrators see the panel.

## Options

| Option | What it does |
|---|---|
| Scan every (minutes) | How often ClarityNet looks for devices: 1, 5 or 15 |
| Network range | Leave it empty and ClarityNet finds your network. Or type a range, like `192.168.1.0/24` |
| Internet check | With each scan, ping Cloudflare or Google to show how fast the internet answers. When it is off, nothing is sent |

These options replace ClarityNet's own settings each time it starts. So change them here, not in ClarityNet's Settings.

## Open it on a phone or another computer

ClarityNet also answers on its own address, port 8765 of your Home Assistant (for example
`http://homeassistant.local:8765`). That address asks for a password. Set it once in ClarityNet, in **Settings >
Security > Password > Set**. Or open the address and type the setup code from the add-on's **Log** tab.

## Home or away in Home Assistant

ClarityNet can show the devices you watch as device trackers (home or away), with no YAML:

1. Install the **Mosquitto broker** add-on and add the **MQTT** integration.
2. Make a Home Assistant user for ClarityNet (**Settings > People**).
3. In ClarityNet, open **Settings > Integrations > Home Assistant (MQTT)**. Type `localhost` as the broker, port 1883,
   and that user and its password. Choose **Test connection**, then **Save and turn on**.
4. Open a device in ClarityNet and turn on **Alert when it joins or leaves**. It shows up in Home Assistant.

A device shows as away after it has been missing for the **Gone after** time (ClarityNet's Settings > Scanning). When
ClarityNet stops, its entities show as unavailable. Turning the integration off removes them.

## Updates

Home Assistant offers each new version of this add-on on the Add-ons page.

## Good to know

- The add-on uses the host network to see your devices, and the right to send ping (NET_RAW).
- Phones with a private Wi-Fi address may show up as a new device after a while. Turn the private address off for
  your home Wi-Fi on the phone.
- Your data (names, history, settings) is in the add-on's own folder and in Home Assistant backups.
