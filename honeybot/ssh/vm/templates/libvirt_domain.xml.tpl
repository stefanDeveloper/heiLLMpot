<domain type='{domain_type}'>
  <name>{domain_name}</name>
  <memory unit='MiB'>{memory_mb}</memory>
  <vcpu placement='static'>{vcpus}</vcpu>
  <os>
    <type arch='{libvirt_arch}' machine='{machine}'>hvm</type>
    {loader_xml}
    <boot dev='hd'/>
  </os>
  <features>
    <acpi/>
    <apic/>
  </features>
  <cpu mode='{cpu_mode}'/>
  <clock offset='utc'/>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{disk_path}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    {cdrom_xml}
    <interface type='{net_type}'>
      <source {net_source_attr}='{net_source_val}'/>
      <model type='virtio'/>
    </interface>
    <serial type='file'>
      <source path='{serial_log_path}'/>
      <target type='isa-serial' port='0'/>
    </serial>
    {virtio_channel_xml}
  </devices>
</domain>
