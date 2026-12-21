# Il2CppDumper（二次元抓宠自走棋魔改版）

本仓库是 [Il2CppDumper](https://github.com/Perfare/Il2CppDumper) 的魔改版本，新增了对 **二次元抓宠自走棋** 使用的 `MHY\x01` 格式 `global-metadata.dat` 的静态解析支持。

## 新增内容

- 识别 `MHY\x01` metadata（`NexusMetadata.cs`）
- 输出 `dump.cs`（`NexusDumper.cs`）
- 输出 `script.json`、`il2cpp.h`、`stringliteral.json`（`NexusAuxDumper.cs`）
- 解析：类型、字段、方法、参数、属性、事件、接口、泛型参数/容器/约束、字段偏移、字段/参数默认值、方法 RVA、自定义特性（含复杂参数）
- 修正：byref 后缀、基础类型别名、泛型参数名、枚举常量、参数 `ref/out/in`
- 方法 RVA 使用真实 methodPointers 表（libil2cpp + 0xBF39BD8，按全局方法 index 索引）；泛型/抽象方法没有实际方法指针时输出 `-1`。

## 构建

```bash
dotnet build Il2CppDumper/Il2CppDumper.csproj -c Release -f net8.0
```

## 运行

```bash
dotnet Il2CppDumper/bin/Release/net8.0/Il2CppDumper.dll <libil2cpp.so> <global-metadata.dat> <输出目录>
```

检测到 `MHY\x01` metadata 后会走 Nexus 静态解析路径，生成：

- `dump.cs`
- `script.json`（方法地址、名称、签名、TypeSignature、Addresses）
- `il2cpp.h`（类/字段结构体头文件）
- `stringliteral.json`（目前为空数组）

## 说明

- 泛型约束已解析到 owner 级别；复杂特性的复杂参数（枚举/数组/typeof 等）已支持。
- `stringliteral.json` 与 `ScriptString` / `ScriptMetadata` 目前为空，因为字符串字面量表和 metadata usage 表尚未定位。
- dummy DLL 生成暂未接入 Nexus 路径。
- 格式笔记见 [docs/FORMAT.md](docs/FORMAT.md)。

本项目保留上游 `LICENSE` 与原始 README；上游版权归原作者所有。
