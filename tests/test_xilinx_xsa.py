"""Unit tests for ablation.analyzers.xilinx_xsa."""

from __future__ import annotations

import io
import json
import struct
import tarfile
import zipfile
from pathlib import Path

import pytest

from ablation.analyzers.xilinx_xsa import (
    EM_MICROBLAZE,
    EM_MICROBLAZE_OLD,
    BdaGraphSummary,
    BifImageSpec,
    HwhDesignSummary,
    MicroBlazeElfSummary,
    MmiMemoryMap,
    XilinxXsaError,
    XilinxXsaReport,
    analyze_cdo_or_npi_stream,
    analyze_xsa_target,
    redact_personal_identifiers,
    safe_xml_fromstring,
)


# ---------------------------------------------------------------------------
# Synthetic Fixture Builders
# ---------------------------------------------------------------------------

SAMPLE_XSA_XML = """<?xml version="1.0" encoding="UTF-8"?>
<Root VersionMajor="1" VersionMinor="15">
  <GenAppInfo Name="Vivado" Version="2023.2.2" CL="4126759" TimeStamp="Mon Oct 28 11:24:24 2024"/>
  <DSA Vendor="xilinx" BoardId="vpk180" DcpEncrypt="false" Unified="true" Fixed="true">
    <Build UsesPR="false" PlatformState="pre_synth" AcceleratorBinaryContent="pdi" TopModuleName="top_template_vpk180"/>
    <Board Name="xilinx.com:vpk180:1.1" Vendor="xilinx.com" Part="xcvp1802-lsvc4072-2MP-e-S" BoardPart="xilinx.com:vpk180:part0:1.1">
      <Memories>
        <Memory Name="axi_noc_0" Type="noc_0" Size="2.00GB" LowestAddress="0" HighestAddress="2147483647"/>
      </Memories>
    </Board>
    <Devices>
      <Device Name="fpga0" Type="8" FpgaDevice="versal:xcvp1802:lsvc4072:-2MP:e:S"/>
    </Devices>
  </DSA>
</Root>
"""

SAMPLE_SYSDEF_XML = """<?xml version="1.0"?>
<Project Version="1" Minor="7">
  <TOOL_VERSION Version="2023.2.2"/>
  <SYSTEMINFO BOARD="xilinx.com:vpk180:1.1" PART="xcvp1802-lsvc4072-2MP-e-S" ARCH="versal" PACKAGE="lsvc4072" DEVICE="xcvp1802" SPEED="-2MP"/>
  <PART Name="xcvp1802-lsvc4072-2MP-e-S">
    <SSIT IS_SSIT="1"/>
    <NUM_OF_SLRS Value="4"/>
  </PART>
  <HIERARCHY Name="top_template_vpk180"/>
  <File Type="HW_HANDOFF" Name="vpk180_ipb.hwh" BD_TYPE="DEFAULT_BD" DESIGN_HIERARCHY="vpk180_bd/vpk180_ipb_i"/>
  <File Type="BDA" Name="vpk180_ipb.bda"/>
  <File Type="MMI" Name="top_template_vpk180.mmi"/>
  <WDIATTRS>
    <WDIATTR ATTRNAME="PMC_CDO_STAGE" ATTRVAL="1"/>
    <WDIATTR ATTRNAME="FPD_CDO_STAGE" ATTRVAL="2"/>
  </WDIATTRS>
</Project>
"""

SAMPLE_HWH_XML = "\ufeff" + """<?xml version="1.0" encoding="UTF-8"?>
<EDKSYSTEM EDWVERSION="1.2" TIMESTAMP="Thu Oct 24 13:53:28 2024" VIVADOVERSION="2023.2.2">
  <SYSTEMINFO ARCH="versal" BOARD="xilinx.com:vpk180:part0:1.1" DEVICE="xcvp1802" NAME="vpk180_ipb" PACKAGE="lsvc4072" SPEEDGRADE="-2MP"/>
  <EXTERNALPORTS>
    <PORT CLKFREQUENCY="333333008" DIR="O" NAME="axi_clk_o" SIGIS="clk" SIGNAME="versal_cips_0_pl0_ref_clk">
      <CONNECTIONS><CONNECTION INSTANCE="versal_cips_0" PORT="pl0_ref_clk"/></CONNECTIONS>
    </PORT>
    <PORT DIR="I" NAME="ext_irq_i" SIGIS="intr" SENSITIVITY="LEVEL_HIGH" SIGNAME="ext_irq_net">
      <CONNECTIONS><CONNECTION INSTANCE="versal_cips_0" PORT="pl_ps_irq0"/></CONNECTIONS>
    </PORT>
  </EXTERNALPORTS>
  <MODULES>
    <MODULE INSTANCE="versal_cips_0" MODTYPE="versal_cips" VLNV="xilinx.com:ip:versal_cips:3.4">
      <MEMORYMAP>
        <MEMRANGE ADDRESSBLOCK="C0_DDR_LOW0" BASEVALUE="0x00000000" HIGHVALUE="0x7FFFFFFF" INSTANCE="axi_noc_0" IS_DATA="TRUE" IS_INSTRUCTION="TRUE" MASTERBUSINTERFACE="FPD_CCI_NOC_0" MEMTYPE="MEMORY" SLAVEBUSINTERFACE="S00_AXI"/>
        <MEMRANGE ADDRESSBLOCK="Reg" BASEVALUE="0x20100000000" HIGHVALUE="0x2010000FFFF" INSTANCE="ipb_axi" IS_DATA="TRUE" IS_INSTRUCTION="FALSE" MASTERBUSINTERFACE="FPD_CCI_NOC_0" MEMTYPE="REGISTER" SLAVEBUSINTERFACE="ipb_axi"/>
        <MEMRANGE ADDRESSBLOCK="Mem0" BASEVALUE="0x20180000000" HIGHVALUE="0x20180001FFF" INSTANCE="axi_bram_ctrl_1" IS_DATA="TRUE" IS_INSTRUCTION="TRUE" MASTERBUSINTERFACE="LPD_AXI_NOC_0" MEMTYPE="MEMORY" SLAVEBUSINTERFACE="S_AXI"/>
      </MEMORYMAP>
      <PORTS>
        <PORT CLKFREQUENCY="99999901" DIR="O" NAME="pl0_ref_clk" SIGIS="clk" SIGNAME="cips_pl0_clk"/>
      </PORTS>
    </MODULE>
    <MODULE INSTANCE="axi_bram_ctrl_1" MODTYPE="axi_bram_ctrl" VLNV="xilinx.com:ip:axi_bram_ctrl:4.1">
      <PARAMETERS>
        <PARAMETER NAME="C_PROTOCOL" VALUE="AXI4"/>
        <PARAMETER NAME="C_DATA_WIDTH" VALUE="32"/>
      </PARAMETERS>
    </MODULE>
  </MODULES>
</EDKSYSTEM>
"""

SAMPLE_BDA_JSON = json.dumps({
    "graphjs": {
        "version": "1.0",
        "vertices": {
            "V0": {"VM": "vpk180_ipb", "VT": "BC"},
            "V1": {
                "VM": "ipb_reg_seg",
                "VT": "AC",
                "MX": "/versal_cips_0",
                "MI": "FPD_CCI_NOC_0",
                "MA": "/versal_cips_0/FPD_CCI_NOC_0",
                "SI": "ipb_axi",
                "SF": "ipb_axi",
                "SS": "Reg",
                "SV": "cern.ch:ipbus:ipb_axi:1.0",
                "BA": "0x20100000000",
                "HA": "0x2010000FFFF",
                "TU": "register",
            },
        },
        "edges": [{"src": "V0", "trg": "V1"}],
    }
})

SAMPLE_MMI_VERSAL_XML = """<?xml version="1.0" encoding="UTF-8"?>
<MemInfo Version="1" Minor="9">
  <MemoryArray InstPath="vpk180_bd/vpk180_ipb_i/axi_bram_ctrl_1_bram" MemoryPrimitive="block" MemoryConfiguration="enabled_configuration">
    <MemoryLayout Name="axi_bram_ctrl_1_bram" CoreMemory_Width="32" MemoryType="RAM_TDP">
      <BRAM MemType="RAMB36" Placement="X2Y49" Read_Width_A="18" Read_Width_B="18" SLR_INDEX="0">
        <DataWidth_PortA MSB="15" LSB="0"/>
        <AddressRange_PortA Begin="0" End="2047"/>
        <BitLayout_PortA pattern="p0_d8_p0_d8"/>
        <Parity ON="false" NumBits="0"/>
      </BRAM>
      <BRAM MemType="RAMB36" Placement="X2Y48" Read_Width_A="18" Read_Width_B="18" SLR_INDEX="0">
        <DataWidth_PortA MSB="31" LSB="16"/>
        <AddressRange_PortA Begin="0" End="2047"/>
        <BitLayout_PortA pattern="p0_d8_p0_d8"/>
        <Parity ON="false" NumBits="0"/>
      </BRAM>
    </MemoryLayout>
  </MemoryArray>
  <Config>
    <Option Name="Part" Val="xcvp1802-lsvc4072-2MP-e-S"/>
  </Config>
  <DRC>
    <Rule Name="RDADDRCHANGE" Val="false"/>
  </DRC>
</MemInfo>
"""

SAMPLE_MMI_PROCESSOR_XML = """<?xml version="1.0" encoding="UTF-8"?>
<MemInfo Version="1" Minor="8">
  <Processor Endianness="Little" InstPath="design_1_i/microblaze_0">
    <AddressSpace Name="lmb_bram_I" Begin="0" End="16383">
      <BusBlock>
        <BitLane MemType="RAMB36" Placement="X1Y10" SLRIndex="1">
          <DataWidth MSB="15" LSB="0"/>
          <AddressRange Begin="0" End="4095"/>
          <Parity ON="true" NumBits="2"/>
        </BitLane>
        <BitLane MemType="RAMB36" Placement="X1Y11" SLRIndex="2">
          <DataWidth MSB="31" LSB="16"/>
          <AddressRange Begin="0" End="4095"/>
          <Parity ON="true" NumBits="2"/>
        </BitLane>
      </BusBlock>
    </AddressSpace>
  </Processor>
  <Config>
    <Option Name="Part" Val="xcvp1802-vsva5601-2MP-e-S"/>
  </Config>
</MemInfo>
"""

SAMPLE_BIF_TEXT = """bitstream_boot_1:
{
 id_code = 0x14d14093
 extended_id_code = 0x01
 id = 0xb
 image
 {
  name = pmc_subsys
  id = 0x1c000001
  partition
  {
   id = 0xb01
   type = bootloader
   file = gen_files/plm.elf
  }
  partition
  {
   id = 0xb0A
   type = pmcdata, load = 0xf2000000
   file = gen_files/pmc_data_slr_1.cdo
  }
 }
}

bitstream_master:
{
 id_code = 0x14d14093
 image
 {
  name = pmc_subsys
  id = 0x1c000001
  partition
  {
   id = 0x01
   type = bootloader
   slr = 0
   file = gen_files/plm.elf
  }
 }
 image
 {
  name = lpd
  id = 0x4210002
  partition
  {
   id = 0x0B
   core = psm
   slr = 0
   file = static_files/psm_fw.elf
  }
 }
}
"""

SAMPLE_ASCII_CDO = """version 2.0
marker 0x64 "PMC_METADATA"
marker 0x2 "top_template_vpk180"
marker 0x4 "xcvp1802-lsvc4072-2MP-e-S"
marker 0x5 "1"
marker 0x64 "PMC_DATA_SLR1"
write 0xf1110000 0x00000001
marker 0x65 "PMC_DATA_SLR1"
"""

SAMPLE_RNPI = "\n".join([
    "Xilinx ASCII NPI Deviceimage",
    "Created by Deviceimage 2023.2.2",
    "Design name: top_template_vpk180;SLR=1;Version=2023.2.2",
    "Architecture: versalpremium",
    "Part: xcvp1802-lsvc4072-2MP-e-S",
    "Date: Thu Oct 24 18:03:03 2024",
    "Bits: 224",
    "00000004",  # remaining header words prefix
    "004F4443",  # "CDO\x00" LE
    "00000200",  # v2.0
    "00000002",  # length = 2 words (1 command + end word)
    "FFB0B9B6",  # ~(4 + 0x004F4443 + 0x200 + 2) & 0xFFFFFFFF
    "00000111",  # GENERIC/Nop (0 words)
    "000001FF",  # End marker
]) + "\n"


def build_synthetic_microblaze_elf(
    *,
    base_va: int = 0xF0200000,
    little_endian: bool = True,
    e_machine: int = EM_MICROBLAZE,
    symbols: tuple[tuple[str, int, int, int], ...] | None = None,
    banner: bytes = b"Xilinx Versal Platform Loader and Manager Release 2023.2 /home/sample_builder_acct/work\x00",
) -> bytes:
    """Build a minimal valid 32-bit MicroBlaze ELF with .vectors.reset, .text, .rodata, .symtab, .strtab."""
    fmt = "<" if little_endian else ">"
    ei_data = 1 if little_endian else 2

    # MicroBlaze instructions:
    # 0x00: imm 0xf020         -> 0xb000f020
    # 0x04: brlid r15, 16      -> 0xb9f40010 (calls base_va + 0x50 + 0x04 + 0x10 = base_va + 0x64)
    # 0x08: addk r0, r0, r0    -> 0x10000000 (delay slot nop)
    # 0x0c: rtsd r15, 8        -> 0xb60f0008
    # 0x10: addk r0, r0, r0    -> 0x10000000
    # 0x14: addik r3, r0, 1    -> 0x30600001 (callee @ +0x14)
    # 0x18: rtsd r15, 8        -> 0xb60f0008
    # 0x1c: addk r0, r0, r0    -> 0x10000000
    vec_words = [0xB000F020, 0xB8080050]
    text_words = [
        0xB000F020,
        0xB9F40010,
        0x10000000,
        0xB60F0008,
        0x10000000,
        0x30600001,
        0xB60F0008,
        0x10000000,
    ]
    vec_bytes = b"".join(struct.pack(fmt + "I", w) for w in vec_words)
    text_bytes = b"".join(struct.pack(fmt + "I", w) for w in text_words)
    text_va = base_va + 0x50

    if symbols is None:
        symbols = (
            ("XPlm_Init", text_va, 20, 2),
            ("XPlmi_SsitSyncSlaves", text_va + 0x14, 12, 2),
            ("XLoader_LoadPdi", text_va + 0x14, 12, 2),
            ("XSecure_AesDecryptData", text_va + 0x14, 12, 2),
            ("XIpiPsu_WriteMessage", text_va + 0x14, 12, 2),
            ("PlmTasks", base_va + 0x200, 16, 1),
        )

    strtab = bytearray(b"\x00")
    sym_entries = [struct.pack(fmt + "IIIBBH", 0, 0, 0, 0, 0, 0)]
    for sname, sva, ssz, stype in symbols:
        noff = len(strtab)
        strtab.extend(sname.encode("ascii") + b"\x00")
        st_info = (1 << 4) | (stype & 0xF)
        sym_entries.append(struct.pack(fmt + "IIIBBH", noff, sva, ssz, st_info, 0, 2))
    symtab_bytes = b"".join(sym_entries)

    shstr_names = ["", ".vectors.reset", ".text", ".rodata", ".symtab", ".strtab", ".shstrtab"]
    shstr = bytearray()
    name_offs = {}
    for nm in shstr_names:
        name_offs[nm] = len(shstr)
        shstr.extend(nm.encode("ascii") + b"\x00")

    ehsize = 52
    phentsize = 32
    shentsize = 40
    phoff = ehsize

    # Layout loadable image starting at 0x60
    load_off = 0x60
    pad_to_text = b"\x00" * (0x50 - len(vec_bytes))
    ro_va = text_va + len(text_bytes)
    load_blob = vec_bytes + pad_to_text + text_bytes + banner

    cur = load_off + len(load_blob)
    if cur % 4:
        load_blob += b"\x00" * (4 - (cur % 4))
    sym_off = load_off + len(load_blob)
    str_off = sym_off + len(symtab_bytes)
    shstr_off = str_off + len(strtab)
    after_strs = shstr_off + len(shstr)
    pad_sh = (4 - (after_strs % 4)) % 4
    shoff = after_strs + pad_sh

    e_ident = b"\x7fELF" + bytes([1, ei_data, 1]) + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        fmt + "HHIIIIIHHHHHH",
        2,              # ET_EXEC
        e_machine,
        1,
        text_va,        # e_entry
        phoff,
        shoff,
        0,
        ehsize,
        phentsize,
        1,              # e_phnum
        shentsize,
        7,              # e_shnum
        6,              # e_shstrndx
    )
    phdr = struct.pack(
        fmt + "8I",
        1,              # PT_LOAD
        load_off,
        base_va,
        base_va,
        len(load_blob),
        len(load_blob) + 0x1000,
        7,
        0x10,
    )
    pre_pad = b"\x00" * (load_off - len(ehdr) - len(phdr))

    shdrs = [
        struct.pack(fmt + "10I", name_offs[""], 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack(fmt + "10I", name_offs[".vectors.reset"], 1, 6, base_va, load_off, len(vec_bytes), 0, 0, 4, 0),
        struct.pack(fmt + "10I", name_offs[".text"], 1, 6, text_va, load_off + 0x50, len(text_bytes), 0, 0, 4, 0),
        struct.pack(fmt + "10I", name_offs[".rodata"], 1, 2, ro_va, load_off + 0x50 + len(text_bytes), len(banner), 0, 0, 4, 0),
        struct.pack(fmt + "10I", name_offs[".symtab"], 2, 0, 0, sym_off, len(symtab_bytes), 5, 1, 4, 16),
        struct.pack(fmt + "10I", name_offs[".strtab"], 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0),
        struct.pack(fmt + "10I", name_offs[".shstrtab"], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]

    return (
        ehdr
        + phdr
        + pre_pad
        + load_blob
        + symtab_bytes
        + bytes(strtab)
        + bytes(shstr)
        + (b"\x00" * pad_sh)
        + b"".join(shdrs)
    )


def build_synthetic_xsa_bytes() -> bytes:
    buf = io.BytesIO()
    plm_elf = build_synthetic_microblaze_elf(base_va=0xF0200000, little_endian=True)
    psm_elf = build_synthetic_microblaze_elf(
        base_va=0xFFC00000,
        little_endian=True,
        symbols=(
            ("XPsmFw_Init", 0xFFC00050, 20, 2),
            ("XPsmFw_DispatchIpiHandler", 0xFFC00064, 12, 2),
        ),
        banner=b"PSM Firmware v2023.2 PsmToPlmEvent\x00",
    )
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xsa.xml", SAMPLE_XSA_XML)
        zf.writestr("sysdef.xml", SAMPLE_SYSDEF_XML)
        zf.writestr("vpk180_ipb.hwh", SAMPLE_HWH_XML)
        zf.writestr("vpk180_ipb.bda", SAMPLE_BDA_JSON)
        zf.writestr("top_template_vpk180.mmi", SAMPLE_MMI_VERSAL_XML)
        zf.writestr("top_template_vpk180.bif", SAMPLE_BIF_TEXT)
        zf.writestr("pdi_files/gen_files/plm.elf", plm_elf)
        zf.writestr("pdi_files/static_files/psm_fw.elf", psm_elf)
        zf.writestr("pdi_files/gen_files/pmc_data_slr_1.cdo", SAMPLE_ASCII_CDO)
        zf.writestr("pdi_files/top_template_vpk180_boot_1.rnpi", SAMPLE_RNPI)
    return buf.getvalue()


def build_synthetic_project_spec_tar_bytes() -> bytes:
    xsa_bytes = build_synthetic_xsa_bytes()
    with zipfile.ZipFile(io.BytesIO(xsa_bytes)) as zf:
        plm_elf = zf.read("pdi_files/gen_files/plm.elf")
        psm_elf = zf.read("pdi_files/static_files/psm_fw.elf")

    ext_bif = SAMPLE_BIF_TEXT.replace("gen_files/", "").replace("static_files/", "")
    files = {
        "project-spec/hw-description/system.xsa": xsa_bytes,
        "project-spec/hw-description/top_template_vpk180.mmi": SAMPLE_MMI_VERSAL_XML.encode("utf-8"),
        "project-spec/hw-description/extracted/top_template_vpk180_0/pdi_files/gen_files/plm.elf": plm_elf,
        "project-spec/hw-description/extracted/top_template_vpk180_0/pdi_files/static_files/psm_fw.elf": psm_elf,
        "project-spec/hw-description/extracted/top_template_vpk180_0/pdi_files/gen_files/pmc_data_slr_1.cdo": SAMPLE_ASCII_CDO.encode("utf-8"),
        "project-spec/hw-description/extracted/top_template_vpk180_0/pdi_files/top_template_vpk180_boot_1.rnpi": SAMPLE_RNPI.encode("utf-8"),
        "project-spec/hw-description/extracted/top_template_vpk180_0/pdi_files/top_template_vpk180.bif": ext_bif.encode("utf-8"),
        "project-spec/configs/.Xil/XSCT-1001-daq11.hep.ucl.ac.uk/vpk180_ipb.bda": SAMPLE_BDA_JSON.encode("utf-8"),
        "project-spec/configs/config.old": (
            'CONFIG_SUBSYSTEM_MACHINE_NAME="versal-vpk180-reva"\n'
            'CONFIG_SUBSYSTEM_HOSTNAME="vpk180-old"\n'
        ).encode("utf-8"),
        "project-spec/configs/config": (
            'CONFIG_SUBSYSTEM_MACHINE_NAME="versal-vpk180-reva"\n'
            'CONFIG_SUBSYSTEM_HOSTNAME="xilinx-vpk180-2023_2"\n'
            'CONFIG_SUBSYSTEM_ETHERNET_VERSAL_CIPS_0_PSPMC_0_PSV_ETHERNET_0_MAC="e0:dd:cc:bb:aa:b5"\n'
            'CONFIG_SUBSYSTEM_ETHERNET_VERSAL_CIPS_0_PSPMC_0_PSV_ETHERNET_0_IP_ADDRESS="192.168.200.181"\n'
            'CONFIG_SUBSYSTEM_ROOTFS_NFS=y\n'
            'CONFIG_SUBSYSTEM_NFSSERVER_IP="192.168.200.4"\n'
            'CONFIG_SUBSYSTEM_NFSROOT_DIR="/mnt/labdisk1/nfsroot"\n'
            'CONFIG_SUBSYSTEM_COPY_TO_TFTPBOOT=y\n'
            'CONFIG_TMP_DIR_LOCATION="/tmp/sample_acct_build"\n'
        ).encode("utf-8"),
        "project-spec/configs/rootfs_config.old": b"CONFIG_system-versal=y\n",
        "project-spec/configs/rootfs_config": (
            "CONFIG_system-versal=y\n"
            "CONFIG_tcf-agent=y\n"
            "CONFIG_imagefeature-debug-tweaks=y\n"
            'CONFIG_ADD_EXTRA_USERS="root:root;petalinux::passwd-expire;"\n'
            'CONFIG_ADD_USERS_TO_SUDOERS="petalinux"\n'
        ).encode("utf-8"),
        "project-spec/configs/busybox/inetd.conf": (
            "# comment\n"
            "telnet\tstream\ttcp\tnowait\troot\ttelnetd\ttelnetd -i\n"
            "ftp\tstream\ttcp\tnowait\troot\tftpd\tftpd -w\n"
        ).encode("utf-8"),
        "project-spec/configs/.statistics": b"HW_FILE=811c766e\n",
        "project-spec/meta-user/conf/user-rootfsconfig": b"CONFIG_peekpoke\n",
        "project-spec/meta-user/recipes-bsp/u-boot/u-boot-xlnx_%.bbappend": b'FILESEXTRAPATHS:prepend := "${THISDIR}/files:"\n',
        "project-spec/meta-user/recipes-bsp/u-boot/files/0001-ubifs.patch": (
            "From: Sample Developer <sample_dev@example.org>\n"
            "Signed-off-by: Sample Developer <sample_dev@example.org>\n"
        ).encode("utf-8"),
        "project-spec/meta-user/recipes-bsp/u-boot/u-boot-xlnx-scr/boot.cmd.generic": (
            "setexpr platform *f11a0004\n"
            "setenv bootargs $bootargs versal_sysmon.secure_mode=0\n"
            "env import -t 0x1000 uEnv.txt\n"
        ).encode("utf-8"),
    }

    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tf:
        for name, payload in files.items():
            ti = tarfile.TarInfo(name=name)
            ti.size = len(payload)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(payload))
    return out.getvalue()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_safe_xml_rejects_xxe_doctype_and_entities():
    xxe_doc = b"""<?xml version="1.0"?>
    <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
    <MemInfo>&xxe;</MemInfo>
    """
    with pytest.raises(XilinxXsaError, match="DTD/XXE"):
        safe_xml_fromstring(xxe_doc, label="evil.mmi")

    entity_only = b"<?xml version='1.0'?><!ENTITY boom '12345'><Root/>"
    with pytest.raises(XilinxXsaError, match="DTD/XXE"):
        safe_xml_fromstring(entity_only, label="bomb.xml")


def test_redact_personal_identifiers_preserves_technical_hosts():
    raw = (
        "Author: Example Person <person_handle@hep.ucl.ac.uk>\n"
        "Path1: /home/person_handle/vivado/vpk180_ipb\n"
        "Path2: /unix/atlas/person_handle/PetaLinux/2023.2\n"
        "Path3: /lab/disk1/tftpboot/person_handle\n"
        "Host: XSCT-1569109-daq11.hep.ucl.ac.uk xcvp1802\n"
    )
    cleaned = redact_personal_identifiers(raw)
    assert "person_handle" not in cleaned
    assert "Example Person" not in cleaned
    assert "<redacted>" in cleaned
    assert "daq11.hep.ucl.ac.uk" in cleaned
    assert "vpk180_ipb" in cleaned
    assert "xcvp1802" in cleaned


def test_mmi_memory_map_both_versal_and_processor_dialects():
    mmi_v = MmiMemoryMap.from_xml(SAMPLE_MMI_VERSAL_XML, label="top_template_vpk180.mmi")
    assert mmi_v.version == "1.9"
    assert mmi_v.part == "xcvp1802-lsvc4072-2MP-e-S"
    assert mmi_v.total_bram_primitives == 2
    assert mmi_v.primitive_counts == {"RAMB36": 2}
    assert mmi_v.total_capacity_bytes == 8192
    assert mmi_v.slr_distribution == {
        "SLR0": {"primitives": 2, "capacity_bytes": 8192, "capacity_bits": 65536}
    }
    assert "X2Y49" in mmi_v.summary()

    mmi_p = MmiMemoryMap.from_xml(SAMPLE_MMI_PROCESSOR_XML, label="mb_lmb.mmi")
    assert mmi_p.blocks[0].schema_kind == "processor"
    assert mmi_p.blocks[0].endianness == "Little"
    assert mmi_p.total_bram_primitives == 2
    assert mmi_p.total_capacity_bytes == 16384
    assert mmi_p.total_parity_bits == 2 * 4096 * 2
    assert set(mmi_p.slr_distribution.keys()) == {"SLR1", "SLR2"}


def test_hwh_and_bda_parsers_json_and_xml():
    hwh = HwhDesignSummary.from_xml(SAMPLE_HWH_XML, label="vpk180_ipb.hwh", bd_type="DEFAULT_BD")
    assert hwh.device == "xcvp1802"
    assert hwh.bd_name == "vpk180_ipb"
    assert len(hwh.modules) == 2
    assert len(hwh.unique_apertures) == 3
    ipb_ap = next(a for a in hwh.unique_apertures if a["slave_instance"] == "ipb_axi")
    assert ipb_ap["base_addr"] == 0x20100000000
    assert ipb_ap["size_bytes"] == 65536
    assert len(hwh.clocks) == 2
    assert len(hwh.interrupts) == 1

    bda_j = BdaGraphSummary.from_bytes(SAMPLE_BDA_JSON.encode("utf-8"), label="vpk180_ipb.bda")
    assert bda_j.format_kind == "graphjs_json"
    assert bda_j.vertex_count == 2
    assert bda_j.edge_count == 1
    assert len(bda_j.address_entries) == 1
    assert bda_j.address_entries[0].base_addr == 0x20100000000
    assert bda_j.address_entries[0].slave_instance == "ipb_axi"

    bda_xml = b"""<?xml version="1.0"?>
    <graphml version="1.0">
      <key id="d0" attr.name="VT"/>
      <key id="d1" attr.name="BA"/>
      <key id="d2" attr.name="HA"/>
      <key id="d3" attr.name="SI"/>
      <node id="n0">
        <data key="d0">AC</data>
        <data key="d1">0xA0000000</data>
        <data key="d2">0xA000FFFF</data>
        <data key="d3">axi_gpio_0</data>
      </node>
      <edge source="n0" target="n0"/>
    </graphml>
    """
    bda_x = BdaGraphSummary.from_bytes(bda_xml, label="legacy.bda")
    assert bda_x.format_kind == "xml"
    assert len(bda_x.address_entries) == 1
    assert bda_x.address_entries[0].base_addr == 0xA0000000


def test_microblaze_elf_summary_little_and_big_endian_and_redaction():
    plm_bytes = build_synthetic_microblaze_elf(base_va=0xF0200000, little_endian=True)
    plm = MicroBlazeElfSummary.from_bytes(plm_bytes, label="plm.elf")
    assert plm.role == "versal_pmc_ppu_plm"
    assert plm.endianness == "little"
    assert plm.e_machine == EM_MICROBLAZE
    assert plm.func_symbol_count == 5
    assert plm.object_symbol_count == 1
    assert "XPlmi_SsitSyncSlaves" in plm.ssit_slr_symbols
    assert "XSecure_AesDecryptData" in plm.crypto_symbols
    assert "XIpiPsu_WriteMessage" in plm.ipi_symbols
    assert plm.text_valid_words == plm.text_total_words == 8
    assert plm.cfg_function_count >= 2
    assert plm.cfg_call_edges >= 1
    assert any("/home/<redacted>/work" in b for b in plm.banner_strings)
    assert all("sample_builder_acct" not in b for b in plm.banner_strings)

    # Big-endian legacy 0xBAAD soft-core LMB BRAM ELF
    lmb_bytes = build_synthetic_microblaze_elf(
        base_va=0x00000000,
        little_endian=False,
        e_machine=EM_MICROBLAZE_OLD,
        symbols=(("main", 0x50, 20, 2),),
        banner=b"Softcore LMB App Release 1.0\x00",
    )
    lmb = MicroBlazeElfSummary.from_bytes(lmb_bytes, label="app.elf")
    assert lmb.role == "softcore_lmb_bram"
    assert lmb.endianness == "big"
    assert lmb.e_machine == EM_MICROBLAZE_OLD
    assert lmb.text_valid_ratio == 1.0


def test_bif_and_cdo_npi_stream_analysis():
    bif = BifImageSpec.from_text(SAMPLE_BIF_TEXT, label="top_template_vpk180.bif")
    assert bif.group_names == ("bitstream_boot_1", "bitstream_master")
    assert bif.id_codes == ("0x14d14093",)
    assert len(bif.partitions) == 4
    assert bif.unauthenticated_count == 4
    assert bif.slr_partition_counts == {"SLR0": 2, "SLR1": 2}

    acdo = analyze_cdo_or_npi_stream(SAMPLE_ASCII_CDO.encode("utf-8"), "pmc_data_slr_1.cdo")
    assert acdo.stream_kind == "ascii_cdo"
    assert acdo.slr_index == 1
    assert acdo.part == "xcvp1802-lsvc4072-2MP-e-S"
    assert "PMC_DATA_SLR1" in acdo.ssit_markers

    rnpi = analyze_cdo_or_npi_stream(SAMPLE_RNPI.encode("ascii"), "top_template_vpk180_boot_1.rnpi")
    assert rnpi.stream_kind == "rnpi"
    assert rnpi.slr_index == 1
    assert rnpi.decoded_size == 28
    assert rnpi.cdo_section_count == 1
    assert rnpi.command_count == 1


def test_xsa_and_project_spec_tar_and_dir_end_to_end(tmp_path: Path):
    xsa_bytes = build_synthetic_xsa_bytes()
    xsa_rep = XilinxXsaReport.from_bytes(xsa_bytes, label="system.xsa")
    assert xsa_rep.metadata.part == "xcvp1802-lsvc4072-2MP-e-S"
    assert xsa_rep.metadata.is_ssit is True
    assert xsa_rep.metadata.slr_count == 4
    assert len(xsa_rep.microblaze_firmwares) == 2
    assert any(f.finding_id == "XSA-BIF-UNAUTH-UNENC" for f in xsa_rep.findings)

    tar_bytes = build_synthetic_project_spec_tar_bytes()
    tar_path = tmp_path / "project-spec.tar.gz"
    tar_path.write_bytes(tar_bytes)

    rep = analyze_xsa_target(tar_path)
    assert isinstance(rep, XilinxXsaReport)
    assert rep.source_kind == "project_spec_tar"
    pa = rep.petalinux_audit
    assert pa is not None
    assert pa.ethernet_mac == "e0:dd:cc:bb:aa:b5"
    assert pa.static_ip == "192.168.200.181"
    assert len(pa.config_diff_lines) > 0
    assert len(pa.rootfs_config_diff_lines) > 0
    assert pa.reconciliation["external_mmi_matches_xsa"] is True
    assert pa.reconciliation["xsct_bda_matching_xsa"] == 1
    assert pa.reconciliation["snapshots"]["top_template_vpk180_0"]["identical_to_xsa_pdi_files"] == 4

    finding_ids = {f.finding_id for f in rep.findings}
    assert {
        "XSA-BIF-UNAUTH-UNENC",
        "XSA-ROOTFS-DEFAULT-CREDENTIALS",
        "XSA-ROOTFS-DEBUG-SURFACE",
        "XSA-INETD-CLEARTEXT-ROOT-DAEMONS",
        "XSA-NET-UNAUTH-NFSROOT-TFTP",
        "XSA-UBOOT-UNSIGNED-ENV-AND-SYSMON",
    }.issubset(finding_ids)

    serialized = json.dumps(rep.to_dict())
    assert "sample_acct_build" not in serialized
    assert "sample_builder_acct" not in serialized

    # Also test directory mode via analyze_xsa_target
    extract_root = tmp_path / "extracted_ps"
    with tarfile.open(tar_path, "r:gz") as tf:
        tf.extractall(extract_root)
    dir_rep = analyze_xsa_target(extract_root / "project-spec")
    assert isinstance(dir_rep, XilinxXsaReport)
    assert dir_rep.source_kind == "project_spec_dir"
    assert dir_rep.petalinux_audit is not None
    assert dir_rep.petalinux_audit.hostname == "xilinx-vpk180-2023_2"


def test_unsafe_archive_path_traversal_rejected():
    bad_zip = io.BytesIO()
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../escape.xml", "<Root/>")
    with pytest.raises(XilinxXsaError, match="unsafe archive member path"):
        XilinxXsaReport.from_bytes(bad_zip.getvalue(), label="evil.xsa")
