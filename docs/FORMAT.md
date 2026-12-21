# 二次元抓宠自走棋 global-metadata.dat（MHY\x01）解析笔记

目标样本：`/storage/emulated/0/Download/DSH-Go/二次元抓宠自走棋/`
- `Managed/Metadata/global-metadata.dat` 24,877,784 字节，开头 `4D 48 59 01` = `MHY\x01`
- `arm64-v8a/libil2cpp.so`，仅导出 `il2cpp_get_api_table`

参考了看雪文章、7.3 国服 PPTX 和 `genshin-android-7.3-cn` 解析器。**本作与 7.2/7.3 原神不同**：libil2cpp.so 中
没有 `MHY` 魔数内嵌 header，各 metadata 表的偏移/步长/字段解码常量直接编译进了访问函数（立即数）。

## 1. 加载与字符串解码

- 字符串路径引用 `global-metadata.dat`：代码 `0x3a8c2d4`；加载函数 `0x3aeec7c`（mmap 原文件，不做解密）。
- 初始化/缓存构建：`0x3a8c2b4`（从调用者传入两个计数输出，0x60=96 个 image/assembly）。
- 字符串 token 解码器：`0x3a8b090`，核心解密段 `0x3a8b8bc`。
- 字符串密文表基址：`0xce65c4`（payload 相对值，文件头 0 开始）。
- 名称字段是 64-bit token：
  - `0x00000000FFFFFFFF` → 空字符串（注意不是 64-bit -1）。
  - 最高位为 1 → 混淆名称，运行时按 token 的 16 个十六进制数字输出（如 `A23C21D4B2ABF0AD`）。
  - 否则：`length = (tok >> 24) & 0xff`，`offset = tok & 0xffffff`，
    `seed = ((tok >> 32) & 0xffffffff) ^ (tok & 0xffffffff)`。
  - 每 8 字节一块 XOR：
    - 首块 key = `(((seed*C1) ^ C3) * C2 ^ C4C) * C4`
    - 之后 `w2 += 0x46507b3b`（32-bit），key = `((((w2*C1)^C3)*C2^C4C)*C4 + C5)`
    - `C1=0x02c1a4991bf6aede`, `C2=0x1f1c4b2b341ae034`, `C3=0x34fef1b758798b39`,
      `C4C=0x782afed033294daf`, `C4=0x3933edb40e66e596`, `C5=0x7773ff1f46507b3b`

## 2. 类型引用（Il2CppType handle）

- 类型句柄表：VA `0xbe59ae0`（libil2cpp `.data.rel.ro`），数量 `114,661`；
  内容由 `.rela.dyn` 的 `R_AARCH64_RELATIVE` 填入，指向 libil2cpp 内的 `Il2CppType`（16 字节）。
- `Il2CppType`：`+0 data(u64)`、`+8 attrs(u16)`、`+0xa type(u8)`、`+0xb flags(u8)`。
- `type` 为 CLASS/VALUETYPE（17/18）及原始类型时，`data` 是 TypeDef 索引；
  数组/指针/泛型实例的 `data` 是重定位指针，需要继续追 `Il2CppArrayType`/`Il2CppGenericClass`。
- 类型定义的 byval 类型句柄：`typeDef+0x0c + 0xba3c2d86`。

## 3. 各表偏移、步长与字段解码

| 表 | 基址 | 步长 | 数量 |
|---|---:|---:|---:|
| TypeDefinitions | `0xd637cc` | `0x5c` (92) | 30,432 |
| Fields | `0x160f820` | 12 | 145,466 |
| Methods | `0x16c308` | 32 | 218,840 |
| Parameters | `0xab24a0` | 12 | 185,783 |
| Properties | `0x14fc980` | 20 | 40,139 |
| Events | `0x102b368` | 24 | 281 |
| Interfaces（类型句柄索引数组） | `0x8f13e0` | 4 | 5,582 |
| Strings 密文 | `0xce65c4` | 块加密 | — |

### TypeDefinition（0xd637cc，0x5c）
- `+0x28` u64 ^ `0x5cf9d5684e035d1c` → name token
- `+0x3c` u64 ^ `0x4d0ff48a5567230d` → namespace token
- `+0x44` u32 + `0xe19421db` → flags
- `+0x14` u32 + `0xd9a76edf` → parent（类型句柄索引）
- `+0x18` u32 ^ `0x45be70a7` → declaring type（类型句柄索引）
- `+0x24` u32 + `0xfaf62808` → generic container index
- `+0x0c` u32 + `0xba3c2d86` → byval 类型句柄索引
- `+0x1c` u32 ^ `0x1cb5a4b5` → field_start
- `+0x04` u32 ^ `0x6779b2fa` → property_start
- `+0x08` u32 + `0xd72af8f7` → event_start
- `+0x10` u32 + `0xa8ec84ed` → interface_start
- `+0x30` u32 + `0x9e06f2b5` → method_start
- 计数 u16：`+0x48`+`0x4953` interfaces、`+0x4c`+`0x51c8` events、
  `+0x50`^`0x0ebf` properties、`+0x52`^`0xc88f` fields、`+0x56`^`0x8d90` methods
- `+0x58` 起始的 u32 是位域（enum 等标志）。

### Field（0x160f820，12）
- `+0x0` u64 + `0xc35a05a0e8e65f0a` → name token
- `+0x8` u32 ^ `0x16a84f2a` → 类型句柄索引（`0xffffffff` 为无）

### Method（0x16c308，32）
- `+0x10` u64 ^ `0x1db2fa8b6038b216` → name token
- `+0x04` u32 ^ `0x55acb57b` → return 类型句柄索引
- `+0x08` u32 + `0xd95603f0` → param_start
- `+0x18` u16 ^ `0x6c77` → MethodAttributes 标志
- `+0x1a` u16 + `0x3aae`、`+0x1c` u16 ^ `0xf23b` → 其他标志/槽位信息
- `+0x1e` u8 - `0x23` → param_count
- `+0x1f` u8 → 标志位（泛型/静态等）

### Parameter（0xab24a0，12）
- `+0x0` u64 + `0xd5f9637bacb20e76` → name token
- `+0x8` u32 + `0x8dff0053` → 类型句柄索引

### Property（0x14fc980，20）
- `+0x0` u32 ^ `0x5fdd651e` → flags
- `+0x4` u64 + `0xc38e01ccb65ef25f` → name token
- `+0x0c` u32 + `0xadc02eff` → setter 索引（类方法数组内索引）
- `+0x10` u32 + `0xf4d9c294` → getter 索引

### Event（0x102b368，24）
- `+0x0` u64 ^ `0x1ff5b9b66e912282` → name token
- `+0x10` u32：`0xae79c8b7` 为无类型，否则 ^ `0x51863748` → 类型句柄索引

## 4. 验证结果

解析器输出数量与运行时 dump.cs 完全一致：
- 类型 30,432（其中正常名称 2,968、最高位为 1 的混淆名称 27,452、空名 12）
- 字段 145,466；方法 218,840；参数 185,783；属性 40,139；事件 281；接口引用 5,582
- `System.Object`（TypeDefIndex 18798）解析出 `.ctor/ReferenceEquals/Equals/GetType/ToString/Finalize/InternalGetHashCode/MemberwiseClone/Equals/GetHashCode`，
  与运行时 dump.cs 一致；数组越界/非法解码检查通过。

## 5. 已知未完成项

- `Il2CppGenericClass` 泛型实参尚未解析，当前用 `<genericinst:VA>` 占位；
- 自定义特性（Attribute）静态表尚未定位；
- images/assemblies、generic parameters/constraints、property/event 其他字段尚未导出；
- field offset 表（运行时在 0x819e08 附近）尚未反推，可由类型布局计算。

## 6. 产物

- `parse_metadata.py`：解析器（`python3 parse_metadata.py --export metadata.json.gz`）
- `metadata.json.gz`：完整导出（11.2 MB 压缩，展开约 102 MB）

## 7. 补充：泛型实例与 image 表（第二轮）

### 泛型实例（Il2CppType.code = 21）
- `Il2CppType.data` 指向 `Il2CppGenericClass`（16 字节，+0/+8 两个重定位指针）。
- `+0x0` → 泛型类型定义的 `Il2CppType`（code=18，data=TypeDefIndex），类型名为基名。
- `+0x8` → `Il2CppGenericInst`：`+0` u32 type_argc，`+8` 指针 → `Il2CppType*[]`（每个元素本身是重定位指针）。
- 输出 `Base<Arg1, Arg2>`。已实现并验证（如 `E5CF...BAE6...<E3F2...>`）。
- SZARRAY（code 29）：`data` 直接是元素 `Il2CppType` 指针；ARRAY（20）才是 `Il2CppArrayType` 指针。

### Images 表（0x888198，stride 0x28，96 项）
- `+0x00` u32 + `0xe9d81ed8` → class_count
- `+0x10` u64 + `0xaf0dfced9257e8c3` → image 名称 token
- `+0x20` u32 ^ `0x722ca1f4` → image index
- `+0x24` u32 + `0xf0f5f6b7` → type_start（全局 TypeDef 起始索引）
- `+0x04` u32 + `0x02ead3f6`、`+0x08` u32 + `0xe94e6ed0`、`+0x0c` u32 ^ `0x2c8bfb1c`、`+0x18` 两个 u32（低/高分别 ^ 0x04b32d91，低再 +0x954d221e）→ 其余 image/assembly 描述字段。
- 已核对：96 个 image 的名称、class_count、累计 type_start 与运行时的 96 个程序集完全一致，累计 30,432 个类。

## 8. 第三轮补完：泛型、特性、字段默认值与方法 RVA

- 泛型容器表：`0x1010dac`，2540 条，16 字节：count = `raw0 ^ 0x133518b6`，
  start = `raw1 + 0xfe7783d2`，marker `0x2541ab4c`=方法容器、`0x2541ab4d`=类型容器，
  owner = `raw3 ^ 0x412b92c7`。
- 泛型参数表：`0xcd2934`，4052 条，20 字节：名称 token = `u64@0 + 0x8d4254b0f7d4ba10`，
  ownerIndex = `u32@8 ^ 0x67977b3c`，flags 等位于 `+0x10/+0x12`。
- 泛型约束映射：方法表 `0x100f04c`（856 条）、类型表 `0x1311384`（525 条），
  每条 8 字节 `{ownerIndex, packed}`，`packed>>24` 为数量、`packed&0xffffff` 为约束类型数组起点；
  约束类型数组在 `0x167254`，类型值按高 4 位分类（1/2/6 可直接回类型句柄表）。
- 自定义特性：范围表 `0x125dbf4`，8 字节/条（`start = raw0 - 0x140cb71f`，`token = raw1 ^ 0x73868762`）；
  每 image 最后一条为 image/assembly 级哨兵；数据 blob 在 `0x109edec`，内容为
  compressed count + count×u32 构造方法索引 + 构造参数 blob。
- 字段默认值表：`0x914644`，20533 条，12 字节：`fieldIndex = raw+8 ^ 0x13a827a3`，
  `typeIndex = raw+0 + 0x8ff031f2`，`dataIndex = raw+4 ^ 0x0c2cc908`，
  数据在 `0x15de4e0`（compressed int 等）；枚举常量已还原（如 `ChessPiece = 0`、`Minion = 1`）。
- 字段偏移：类型表 `0x15c095c` (u32/type) → 块表 `0x8f6b20` (12B/block) → 槽表 `0x819e08` (u32/field)，
  offset = `(value & 0xffffff)`；type57 等已验证与运行时一致。
- 方法 RVA：u16 表 `0x13123ec + methodIndex*2` → 方法指针表 `0xbcae720 + idx*8`（`.rela.dyn`）。
  泛型方法/泛型类型方法与 abstract 方法运行时为存根 `0x3A93598`（共 10689 个，已校准）。

## 9. Il2CppDumper 源码适配

在 `Il2CppDumper-static` 中新增：
- `Il2CppDumper/NexusMetadata.cs`：MHY01 metadata + ELF relocation + Il2CppType 解析；
- `Il2CppDumper/NexusDumper.cs`：输出 `dump.cs`（类型/字段/属性/方法/RVA/字段偏移/特性/枚举常量）；
- `Program.cs` / `MetadataInput.cs`：自动识别 MHY\x01 metadata 并走 Nexus 路径。

构建/运行：
```
dotnet build Il2CppDumper/Il2CppDumper.csproj -c Release -f net8.0
dotnet Il2CppDumper/bin/Release/net8.0/Il2CppDumper.dll <libil2cpp.so> <global-metadata.dat> <outdir>
```
实测：30432 类型 / 218840 方法 / 145466 字段，输出 `dump.cs` 约 43.1MB、1,089,923 行。

## 10. 复杂特性参数与泛型约束补全

- 特性参数已按标准 IL2CPP blob 完整解码：压缩整数、基础数值、字符串、枚举（0x55）、
  数组（0x1d）、`typeof`（0xff），以及同一 member 多个特性依次排列的参数块。
  `Il2CppDumper` 的 `NexusMetadata.RenderAttribute` 现在能输出 `typeof(...)`、
  `new[] { ... }`、枚举数值和命名参数。
- 泛型约束解析：
  - kind3：低 24 位索引 libil2cpp 中 `0x1aa7ad8` 的 12 字节 TypeSpec 表；
    `methodIndex = raw0 ^ 0x45042dca`，`classInstIndex = raw8 ^ 0x7026734b`，
    通过该方法所属的 typeDef + classInst 泛型参数还原类型名。
  - kind5：索引 metadata `0x160f718` 的 33 条 8 字节表；
    `targetType = raw0 + 0xf497b71a`，`typeToken = raw4 + 0xcef912b3`。
  - 全部 5,165 条约束现已解析，无未解析项。
