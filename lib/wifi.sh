# shellcheck shell=bash
# Parsing of "iw phy <phy> info" (stdin). Kept separate so tests can feed samples.

# yes|no: does the hardware support AP mode? Only the "Supported interface modes"
# list counts, not "software interface modes" (AP/VLAN there is no real AP).
phy_ap_mode() {
    awk '/^\tSupported interface modes:/{f=1; next}
         f && /^\t[^\t]/{f=0}
         f && /^\t\t *\* AP$/{ap=1}
         END{print (ap ? "yes" : "no")}'
}

# e.g. "2.4/5/6 GHz" from the Band 1/2/4 sections ("? GHz" if none)
phy_bands() {
    awk '/^\tBand 1:/{b=b" 2.4"} /^\tBand 2:/{b=b" 5"} /^\tBand 4:/{b=b" 6"}
         END{sub(/^ /,"",b); gsub(/ /,"/",b); print (b=="" ? "?" : b) " GHz"}'
}
