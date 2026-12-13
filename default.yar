rule CaseTrace_Demo_Marker {
    meta:
        description = "Synthetic case marker"
    strings:
        $marker = "CASETRACE_SYNTHETIC_EVIDENCE" ascii
    condition:
        $marker
}
