globalThis.ElfLabels = (() => {
  const bilingual = (zh, en) => zh + '（' + en + '）';
  const viewEnglish = {
    overview: 'Overview', header: 'ELF Header', segments: 'Program Headers',
    sections: 'Section Headers', dynamic: 'Dynamic Entries', symbols: 'Symbol Tables',
    relocs: 'Relocations', notes: 'Notes', strings: 'String Tables',
    sources: 'Source Paths', extra: 'Extended Structures', hex: 'Raw Bytes',
    advanced: 'Advanced Parser'
  };
  const fieldChinese = {
    EI_MAG: 'ELF 签名', EI_CLASS: 'ELF 位宽', EI_DATA: '字节序',
    EI_VERSION: '标识版本', EI_OSABI: '操作系统 ABI', EI_ABIVERSION: 'ABI 版本',
    EI_PAD: '保留填充', e_type: '文件类型', e_machine: '处理器架构',
    e_version: '格式版本', e_entry: '入口虚拟地址', e_phoff: '程序头表偏移',
    e_shoff: '节头表偏移', e_flags: '处理器标志', e_ehsize: '文件头大小',
    e_phentsize: '程序头条目大小', e_phnum: '程序头条目数',
    e_shentsize: '节头条目大小', e_shnum: '节头条目数', e_shstrndx: '节名字符串表索引',
    p_type: '段类型', p_flags: '段权限', p_offset: '段文件偏移', p_vaddr: '段虚拟地址',
    p_paddr: '段物理地址', p_filesz: '段文件大小', p_memsz: '段内存大小', p_align: '段对齐',
    sh_name: '节名偏移', sh_type: '节类型', sh_flags: '节标志', sh_addr: '节虚拟地址',
    sh_offset: '节文件偏移', sh_size: '节大小', sh_link: '关联节索引', sh_info: '附加信息',
    sh_addralign: '节地址对齐', sh_entsize: '节条目大小',
    d_tag: '动态标签', d_un: '动态条目值',
    st_name: '符号名偏移', st_info: '符号绑定与类型', st_other: '符号可见性',
    st_shndx: '符号节索引', st_value: '符号值', st_size: '符号大小',
    r_offset: '重定位位置', r_info: '重定位信息', r_addend: '显式加数',
    r_ssym: '特殊符号索引', r_type3: '第三重重定位类型', r_type2: '第二重重定位类型',
    R_SYM: '重定位符号索引', R_TYPE: '重定位类型',
    n_namesz: '注记所有者名称大小', n_descsz: '注记描述大小', n_type: '注记类型',
    name: '注记所有者名称', desc: '注记描述数据', os: '操作系统编号',
    major: '最低 ABI 主版本', minor: '最低 ABI 次版本', patch: '最低 ABI 修订号',
    pr_type: 'GNU 属性类型', pr_datasz: 'GNU 属性数据大小', pr_data: 'GNU 属性数据',
    string: '字符串', pointer: '指针', relr: '重定位地址或位图', versym: '符号版本索引',
    got_entry: '全局偏移表槽位', jcr_entry: 'Java 类注册指针', instruction: '机器指令', abbrev_code: '缩略声明编号',
    attribute: '属性编号', form: '属性编码', tag: '条目标签', has_children: '是否有子条目',
    implicit_const: '隐式常量', opcode: '操作码', opcode_length: '扩展指令长度',
    extended_opcode: '扩展操作码', operand: '操作数', discriminator: '区分编号',
    directory_index: '目录索引', timestamp: '修改时间', file_size: '文件大小',
    address: '地址', begin: '起始地址或偏移', end: '结束地址或偏移',
    expression_length: '表达式长度', expression: '位置表达式',
    cie_id: '公共信息条目标识', cie_pointer: '公共信息条目指针', augmentation: '扩展字段编码字符串',
    code_alignment_factor: '代码对齐因子', data_alignment_factor: '数据对齐因子',
    return_address_register: '返回地址寄存器', initial_location: '起始位置',
    address_range: '地址范围长度', augmentation_length: '扩展字段长度', fde_encoding: 'FDE 指针编码',
    lsda_encoding: 'LSDA 指针编码', personality_encoding: '个性例程指针编码',
    personality_pointer: '个性例程指针', lsda_pointer: '语言特定数据区指针',
    cfi_instruction: '调用帧指令', eh_frame_ptr_enc: '展开表指针编码', fde_count_enc: '展开条目数编码',
    relative_slot: '相对重定位槽位', object_padding: '对象布局填充',
    table_enc: '查找表条目编码', eh_frame_ptr: '展开表指针', fde_count: '展开条目数', fde_pointer: '展开条目指针',
    DW_AT_name: '名称', DW_AT_type: '类型引用', DW_AT_byte_size: '字节大小',
    DW_AT_low_pc: '起始指令地址', DW_AT_high_pc: '结束指令地址或长度',
    DW_AT_location: '对象位置', DW_AT_ranges: '地址范围列表', DW_AT_stmt_list: '行号表偏移',
    DW_AT_decl_file: '声明所在文件', DW_AT_decl_line: '声明行号', DW_AT_decl_column: '声明列号',
    DW_AT_comp_dir: '编译目录', DW_AT_producer: '生成工具', DW_AT_language: '编程语言',
    flags: '节组标志', section_index: '节索引', path: '动态加载器路径',
    ch_type: '压缩算法', ch_reserved: '保留字段', ch_size: '解压后大小', ch_addralign: '原始节对齐',
    vd_version: '版本定义结构版本', vd_flags: '版本定义标志', vd_ndx: '版本定义索引',
    vd_cnt: '辅助记录数', vd_hash: '版本名哈希', vd_aux: '首个辅助记录偏移', vd_next: '下个版本定义偏移',
    vn_version: '版本需求结构版本', vn_cnt: '辅助记录数', vn_file: '依赖库名称偏移',
    vn_aux: '首个辅助记录偏移', vn_next: '下个版本需求偏移',
    vda_name: '版本名称偏移', vda_next: '下个辅助记录偏移', vna_hash: '所需版本名称哈希',
    vna_flags: '版本依赖标志', vna_other: '符号版本索引', vna_name: '所需版本名称偏移',
    vna_next: '下个辅助记录偏移', nbuckets: '哈希桶数', nbucket: '哈希桶数',
    nchain: '哈希链条目数', symoffset: '首个可散列符号索引', bloom_size: '布隆过滤器字数',
    bloom_shift: '布隆过滤器移位量', bloom: '布隆过滤器', bucket: '哈希桶', chain: '哈希链',
    initial_length: '初始长度', unit_length: '单元长度', version: 'DWARF 版本',
    address_size: '地址大小', debug_abbrev_offset: '调试缩略表偏移', segment_selector_size: '段选择器大小',
    type_signature: '类型签名', type_offset: '类型条目偏移', unit_type: '单元类型', dwo_id: '分离调试标识',
    header_length: '行号表头长度', minimum_instruction_length: '最短指令长度',
    maximum_operations_per_instruction: '单条指令最大操作数', default_is_stmt: '默认语句标志',
    line_base: '行号增量基值', line_range: '行号增量范围', opcode_base: '首个特殊操作码',
    standard_opcode_lengths: '标准操作码的操作数数量', include_directories_end: '目录表结束标记',
    file_names_end: '文件表结束标记', header_extra: '表头剩余字节',
    directories_count: '目录数', file_names_count: '文件数',
    directory_entry_format_count: '目录条目字段数', file_name_entry_format_count: '文件条目字段数',
    DW_LNCT_path: '路径', DW_LNCT_directory_index: '目录索引', DW_LNCT_timestamp: '修改时间',
    DW_LNCT_size: '文件大小', DW_LNCT_MD5: 'MD5 摘要'
  };

  function fieldLabel(name) {
    const key = name.replace(/\[\d+\]/g, '');
    let zh = Object.hasOwn(fieldChinese, key) ? fieldChinese[key] : undefined;
    if (!zh) {
      const format = /^(directory|file_name)_entry_format\.(content_type|form)$/.exec(key);
      if (format) zh = (format[1] === 'directory' ? '目录' : '文件') +
        (format[2] === 'form' ? '字段编码' : '字段类型');
      else if (key.startsWith('DW_LNCT_')) {
        zh = key.endsWith('_length')
          ? (fieldChinese[key.slice(0, -7)] || '扩展字段') + '数据块长度'
          : '扩展字段';
      }
    }
    return bilingual(zh || (key.startsWith('DW_AT_')?'调试属性':'字段'), name);
  }

  return { bilingual, viewEnglish, fieldLabel };
})();
