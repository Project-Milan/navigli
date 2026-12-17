#include "navigli/game_packets.hpp"

#include "navigli/nbt.hpp"

#include <nlohmann/json.hpp>

namespace navigli {

bool readItemStack(porta::ReadOnlyBinaryStream& r, ItemStack& out) {
    // Every field, even for an empty stack (8 bytes): the network item id (int16 LE, the
    // ItemRegistry id), count (u16), aux (uvarint), an optional stack net id (bool + varint), the
    // block runtime id (varint) and the user data (a length-prefixed blob: NBT, can-place-on /
    // can-destroy lists).
    const size_t start = r.pos();
    out = ItemStack{};
    out.id = static_cast<int16_t>(r.getUnsignedShort());
    out.count = r.getUnsignedShort();
    out.aux = r.getUnsignedVarInt();
    if (r.getBool()) out.netId = r.getVarInt();
    out.blockRuntimeId = static_cast<int32_t>(r.getUnsignedVarInt()); // unsigned (stone x5: c8 29 = 5320, stone)
    out.userData = r.getString();
    if (r.overflowed()) return false;
    out.raw = r.bytesSince(start);
    return true;
}

Nbt itemUserNbt(const ItemStack& s) {
    if (s.userData.size() < 3) return {};
    porta::ReadOnlyBinaryStream r(s.userData.data(), s.userData.size());
    if (static_cast<int16_t>(r.getUnsignedShort()) != -1 || r.getByte() != 1) return {};
    Nbt n = Nbt::readLittleEndian(r);
    return r.overflowed() ? Nbt{} : n;
}

std::string itemCustomName(const ItemStack& s) { return itemUserNbt(s).at("display").str("Name"); }

std::string writeItemStack(const ItemStack& s) {
    if (s.empty()) return emptyItemStackBytes();
    porta::BinaryStream w;
    w.writeUnsignedShort(static_cast<uint16_t>(s.id));
    w.writeUnsignedShort(s.count);
    w.writeUnsignedVarInt(s.aux);
    w.writeBool(s.netId != 0); // a stack the server hasn't named (one being dropped) carries none
    if (s.netId != 0) w.writeVarInt(s.netId);
    w.writeUnsignedVarInt(static_cast<uint32_t>(s.blockRuntimeId));
    w.writeString(s.userData);
    return w.take();
}

std::string emptyItemStackBytes() { return std::string(8, '\0'); }

bool readItemRegistry(porta::ReadOnlyBinaryStream& r, std::vector<ItemRegistryEntry>& out) {
    const uint32_t count = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < count && !r.overflowed(); ++i) {
        ItemRegistryEntry e;
        e.name = r.getString();
        e.id = static_cast<int16_t>(r.getUnsignedShort());
        (void)r.getBool();       // component based
        (void)r.getVarInt();     // item version
        const Nbt data = Nbt::readNetwork(r); // component data
        // A data-driven item's icon: components.item_properties["minecraft:icon"].textures.default
        // (or the older "texture"), an item_texture.json key.
        if (const Nbt* icon = data.at("components").at("item_properties").get("minecraft:icon")) {
            e.icon = icon->at("textures").str("default");
            if (e.icon.empty()) e.icon = icon->str("texture");
        }
        // Its stack size: item_properties' max_stack_size (a number, or {value}).
        const Nbt& m = data.at("components").at("item_properties").at("max_stack_size");
        e.maxStack = m.isCompound()           ? static_cast<int>(m.num("value"))
                     : m.type == NbtType::End ? 0
                                              : static_cast<int>(m.i ? m.i : m.f);
        // Its name: minecraft:display_name's value (a .lang key, or the text itself).
        e.displayName = data.at("components").at("minecraft:display_name").str("value");
        // Its digging speeds: minecraft:digger's destroy_speeds, each {block, speed}; the block a
        // name (or {name}) or {tags: "<MoLang>"}, of which the tag queries' quoted names are kept.
        for (const Nbt& ds : data.at("components").at("minecraft:digger").at("destroy_speeds").list) {
            ItemRegistryEntry::Digger d;
            d.speed = static_cast<float>(ds.num("speed", 1.0));
            const Nbt& block = ds.at("block");
            if (block.type == NbtType::String) d.block = block.s;
            else if (!block.str("name").empty()) d.block = block.str("name");
            const std::string tags = block.str("tags");
            const bool all = tags.find("all_tag") != std::string::npos;
            for (size_t q = tags.find_first_of("'\""); q != std::string::npos;) {
                const size_t end = tags.find(tags[q], q + 1);
                if (end == std::string::npos) break;
                (all ? d.allTags : d.anyTags).push_back(tags.substr(q + 1, end - q - 1));
                q = tags.find_first_of("'\"", end + 1);
            }
            if (!d.block.empty() || !d.anyTags.empty() || !d.allTags.empty()) e.digger.push_back(std::move(d));
        }
        out.push_back(std::move(e));
    }
    return !r.overflowed();
}

namespace {

void skipContainerName(porta::ReadOnlyBinaryStream& r) {
    (void)r.getByte();             // container enum name
    if (r.getBool()) (void)r.getUnsignedInt(); // dynamic id (optional)
}

} // namespace

bool readInventoryContent(porta::ReadOnlyBinaryStream& r, InventoryContent& out) {
    out.container = r.getUnsignedVarInt();
    const uint32_t count = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < count && !r.overflowed(); ++i) {
        ItemStack s;
        if (!readItemStack(r, s)) return false;
        out.slots.push_back(std::move(s));
    }
    out.containerName = r.getByte();
    if (r.getBool()) (void)r.getUnsignedInt(); // dynamic id
    ItemStack storage;
    readItemStack(r, storage);
    return !r.overflowed();
}

bool readContainerOpen(porta::ReadOnlyBinaryStream& r, ContainerOpen& out) {
    out.id = r.getByte();
    out.type = static_cast<int8_t>(r.getByte());
    out.x = r.getVarInt();
    out.y = r.getVarInt();
    out.z = r.getVarInt();
    out.actorUniqueId = r.getVarInt64();
    return !r.overflowed();
}

bool readInventorySlot(porta::ReadOnlyBinaryStream& r, InventorySlot& out) {
    out.container = r.getUnsignedVarInt();
    out.slot = r.getUnsignedVarInt();
    skipContainerName(r);
    readItemStack(r, out.item); // (no storage item here, unlike InventoryContent)
    return !r.overflowed();
}

bool readInventoryTransactionSlots(porta::ReadOnlyBinaryStream& r, std::vector<InventorySlot>& out) {
    enum class Source : uint32_t { Container = 0 };

    // A legacy request (with its own slot lists) and the item-use kinds have other layouts: only the
    // plain kind, with none of those, is read.
    const int32_t legacyRequestId = r.getVarInt();
    const uint32_t legacySlotLists = r.getUnsignedVarInt();
    const uint32_t kind = r.getUnsignedVarInt();
    if (r.overflowed() || legacyRequestId != 0 || legacySlotLists != 0 || kind != 0) return false;

    const uint32_t actions = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < actions && !r.overflowed(); ++i) {
        const uint32_t source = r.getUnsignedVarInt();
        const bool hasContainer = r.getBool();
        const uint32_t container = hasContainer ? r.getByte() : 0;
        if (r.getBool()) (void)r.getUnsignedVarInt(); // a world change's flags
        const uint32_t slot = r.getUnsignedVarInt();

        ItemStack before;
        ItemStack after;
        if (!readItemStack(r, before) || !readItemStack(r, after)) return false;
        if (source == static_cast<uint32_t>(Source::Container) && hasContainer) out.push_back({container, slot, after});
    }
    return !r.overflowed();
}

bool readUpdateAttributes(porta::ReadOnlyBinaryStream& r, uint64_t& runtimeId, std::vector<Attribute>& out) {
    runtimeId = r.getUnsignedVarInt64();
    const uint32_t count = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < count && !r.overflowed(); ++i) {
        Attribute a;
        a.min = r.getFloat();
        a.max = r.getFloat();
        a.current = r.getFloat();
        (void)r.getFloat(); // default min
        (void)r.getFloat(); // default max
        (void)r.getFloat(); // default
        a.name = r.getString();
        const uint32_t modifiers = r.getUnsignedVarInt();
        for (uint32_t m = 0; m < modifiers && !r.overflowed(); ++m) {
            (void)r.getString(); // id
            (void)r.getString(); // name
            (void)r.getFloat();  // amount
            (void)r.getInt();    // operation
            (void)r.getInt();    // operand
            (void)r.getBool();   // serializable
        }
        out.push_back(std::move(a));
    }
    (void)r.getUnsignedVarInt64(); // tick
    return !r.overflowed();
}

bool readText(porta::ReadOnlyBinaryStream& r, TextMessage& out) {
    out.localize = r.getBool();
    out.variant = static_cast<int>(r.getUnsignedVarInt());
    out.type = static_cast<TextType>(r.getUnsignedVarInt()); // uint8 + Compression: a uvarint
    if (out.variant == 1) out.author = r.getString();
    out.message = r.getString();
    if (out.variant == 2) {
        const uint32_t n = r.getUnsignedVarInt();
        for (uint32_t i = 0; i < n && !r.overflowed(); ++i) out.params.push_back(r.getString());
    }
    (void)r.getString(); // sender xuid
    (void)r.getString(); // platform id
    (void)r.getString(); // filtered message
    return !r.overflowed();
}

bool readMobEquipment(porta::ReadOnlyBinaryStream& r, MobEquipment& out) {
    out.runtimeId = r.getUnsignedVarInt64();
    if (!readItemStack(r, out.item)) return false;
    out.slot = r.getByte();
    out.selectedSlot = r.getByte();
    out.container = r.getByte();
    return !r.overflowed();
}

bool readMobArmorEquipment(porta::ReadOnlyBinaryStream& r, MobArmorEquipment& out) {
    out.runtimeId = r.getUnsignedVarInt64();
    for (ItemStack* s : {&out.head, &out.torso, &out.legs, &out.feet, &out.body})
        if (!readItemStack(r, *s)) return false;
    return !r.overflowed();
}

std::string writeMobEquipment(const MobEquipment& m) {
    porta::BinaryStream w;
    w.writeUnsignedVarInt64(m.runtimeId);
    w.writeBytes(m.item.raw.empty() ? emptyItemStackBytes() : m.item.raw);
    w.writeByte(m.slot);
    w.writeByte(m.selectedSlot);
    w.writeByte(m.container);
    return w.take();
}

bool readDeathInfo(porta::ReadOnlyBinaryStream& r, DeathInfo& out) {
    out.cause = r.getString();
    const uint32_t n = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < n && !r.overflowed(); ++i) out.params.push_back(r.getString());
    return !r.overflowed();
}

bool readSpawnParticleEffect(porta::ReadOnlyBinaryStream& r, ParticleEffectSpawn& out) {
    out.dimension = r.getByte();
    out.actorUniqueId = r.getVarInt64();
    out.position.x = r.getFloat();
    out.position.y = r.getFloat();
    out.position.z = r.getFloat();
    out.effect = r.getString();
    if (r.getBool()) { // the MoLang variable map (optional on the wire)
        const nlohmann::json j = nlohmann::json::parse(r.getString(), nullptr, false);
        if (j.is_array())
            for (const nlohmann::json& v : j) {
                const std::string name = v.value("name", std::string());
                const nlohmann::json& val = v.value("value", nlohmann::json());
                if (name.empty() || !val.is_object()) continue;
                const nlohmann::json& x = val.value("value", nlohmann::json());
                if (x.is_number()) out.variables.emplace_back(name, x.get<double>());
                else if (x.is_object())
                    for (const char* c : {"x", "y", "z"})
                        if (x.contains(c) && x[c].is_number())
                            out.variables.emplace_back(name + "." + c, x[c].get<double>());
            }
    }
    return !r.overflowed();
}

bool readSetTitle(porta::ReadOnlyBinaryStream& r, SetTitle& out) {
    out.type = static_cast<TitleType>(r.getVarInt());
    out.text = r.getString();
    out.fadeIn = r.getVarInt();
    out.stay = r.getVarInt();
    out.fadeOut = r.getVarInt();
    (void)r.getString(); // xuid
    (void)r.getString(); // platform online id
    (void)r.getString(); // filtered message
    return !r.overflowed();
}

bool readPlaySound(porta::ReadOnlyBinaryStream& r, PlaySound& out) {
    out.name = r.getString();
    out.position.x = r.getVarInt() / 8.0f;
    out.position.y = r.getVarInt() / 8.0f;
    out.position.z = r.getVarInt() / 8.0f;
    out.volume = r.getFloat();
    out.pitch = r.getFloat();
    out.loops = r.getVarInt();
    out.bypassRange = r.getBool();
    if (r.getBool()) (void)r.getUnsignedInt64(); // server sound handle
    if (r.getBool()) (void)r.getFloat();         // playback position (seconds)
    return !r.overflowed();
}

bool readLevelSoundEvent(porta::ReadOnlyBinaryStream& r, LevelSoundEvent& out) {
    // The event name if what's there reads as one (lower case, digits, '.', '_'), else the numeric id.
    porta::ReadOnlyBinaryStream probe = r;
    const std::string name = probe.getString();
    bool isName = !probe.overflowed() && !name.empty() && name.size() <= 96;
    for (char c : name) isName = isName && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_');
    if (isName) {
        out.event = name;
        r = probe;
    } else {
        out.eventId = static_cast<int64_t>(r.getUnsignedVarInt());
    }
    out.position.x = r.getFloat();
    out.position.y = r.getFloat();
    out.position.z = r.getFloat();
    out.data = r.getVarInt();
    out.actor = r.getString();
    out.baby = r.getBool();
    out.global = r.getBool();
    if (r.remaining() >= 8) out.actorUniqueId = static_cast<int64_t>(r.getUnsignedInt64()); // then a fire-at position
    return !r.overflowed();
}

bool readStopSound(porta::ReadOnlyBinaryStream& r, StopSound& out) {
    out.name = r.getString();
    out.all = r.getBool();
    out.music = r.getBool();
    return !r.overflowed();
}

bool readPrimitiveShapes(porta::ReadOnlyBinaryStream& r, std::vector<PrimitiveShape>& out) {
    auto vec3 = [&r]() { return porta::Vec3{r.getFloat(), r.getFloat(), r.getFloat()}; };
    const uint32_t n = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < n && !r.overflowed(); ++i) {
        PrimitiveShape s;
        s.id = r.getUnsignedVarInt64();
        if (r.getBool()) s.type = static_cast<PrimitiveShape::Type>(r.getByte());
        if (r.getBool()) s.location = vec3();
        if (r.getBool()) s.scale = r.getFloat();
        if (r.getBool()) s.rotation = vec3();
        if (r.getBool()) s.timeLeft = r.getFloat();
        if (r.getBool()) s.maxRenderDistance = r.getFloat();
        if (r.getBool()) s.color = r.getUnsignedInt();
        if (r.getBool()) s.dimension = r.getVarInt();
        if (r.getBool()) s.attachedTo = r.getVarInt64();
        // The type's data: a variant index (0 = none), then its fields.
        switch (r.getUnsignedVarInt()) {
        case 1: // arrow: each optional — end, head length, head radius, segments
            if (r.getBool()) s.end = vec3();
            if (r.getBool()) (void)r.getFloat();
            if (r.getBool()) (void)r.getFloat();
            if (r.getBool()) (void)r.getByte();
            break;
        case 2: // text: the text, rotation use, an optional background, line gap, depth test, backfaces
            // Only the background is an optional: a captured label is the text, 00, 01 + a colour,
            // a float, then three flag bytes (depth test off, both backfaces on), to its last byte.
            s.text = r.getString();
            (void)r.getBool(); // uses its rotation (else it faces the camera)
            if (r.getBool()) s.textBackground = r.getUnsignedInt();
            (void)r.getFloat(); // line gap height
            s.depthTest = r.getBool();
            (void)r.getBool(); // background backface
            (void)r.getBool(); // text backface
            break;
        case 3: s.end = vec3(); break; // box bound
        case 4: s.end = vec3(); break; // line end
        case 5: (void)r.getByte(); break; // sphere segments
        case 6: // cylinder: radius x, radius z, height, segments
            for (int k = 0; k < 5; ++k) (void)r.getFloat();
            (void)r.getByte();
            break;
        case 7: // pyramid: width, optional depth, height
            (void)r.getFloat();
            if (r.getBool()) (void)r.getFloat();
            (void)r.getFloat();
            break;
        case 8: // ellipsoid: radii, segments per axis
            (void)vec3();
            (void)r.getByte();
            break;
        case 9: // cone: radii, height, segments
            for (int k = 0; k < 3; ++k) (void)r.getFloat();
            (void)r.getByte();
            break;
        default: break;
        }
        out.push_back(std::move(s));
    }
    // (The captured text shapes carry 3 more bytes after the documented text options, not in the
    // 2193 docs; every capture holds one shape, complete before them, so they are left unread.)
    return !out.empty() || !r.overflowed();
}

bool readVoxelShapes(porta::ReadOnlyBinaryStream& r, VoxelShapes& out) {
    const uint32_t n = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < n && !r.overflowed(); ++i) {
        VoxelShape s;
        s.sizeX = r.getByte();
        s.sizeY = r.getByte();
        s.sizeZ = r.getByte();
        const uint32_t cells = r.getUnsignedVarInt();
        for (uint32_t c = 0; c < cells && !r.overflowed(); ++c) s.cells.push_back(r.getByte());
        for (std::vector<float>* axis : {&s.xs, &s.ys, &s.zs}) {
            const uint32_t m = r.getUnsignedVarInt();
            for (uint32_t k = 0; k < m && !r.overflowed(); ++k) axis->push_back(r.getFloat());
        }
        out.shapes.push_back(std::move(s));
    }
    const uint32_t names = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < names && !r.overflowed(); ++i) {
        std::string name = r.getString();
        out.names[std::move(name)] = r.getUnsignedShort();
    }
    out.customCount = r.getUnsignedShort();
    return !r.overflowed();
}

bool readLocatorBar(porta::ReadOnlyBinaryStream& r, std::vector<Waypoint>& out) {
    const uint32_t n = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < n && !r.overflowed(); ++i) {
        Waypoint w;
        w.uuidHigh = r.getUnsignedInt64();
        w.uuidLow = r.getUnsignedInt64();
        w.updateFlags = r.getUnsignedInt();
        if (r.getBool()) w.visible = r.getBool();
        if (r.getBool()) {
            const porta::Vec3 p{r.getFloat(), r.getFloat(), r.getFloat()};
            w.position = p;
            w.dimension = r.getVarInt();
        }
        if (r.getBool()) w.texture = r.getString();
        if (r.getBool()) {
            const porta::Vec2 s{r.getFloat(), r.getFloat()};
            w.iconSize = s;
        }
        if (r.getBool()) w.color = r.getUnsignedInt();
        if (r.getBool()) (void)r.getBool(); // client position authority
        if (r.getBool()) w.actor = r.getVarInt64();
        w.action = static_cast<Waypoint::Action>(r.getUnsignedVarInt());
        out.push_back(std::move(w));
    }
    return !r.overflowed();
}

bool readSetHud(porta::ReadOnlyBinaryStream& r, SetHud& out) {
    const uint32_t n = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < n && !r.overflowed(); ++i) out.elements.push_back(static_cast<HudElement>(r.getVarInt()));
    out.hide = r.getVarInt() == 0; // HudVisibility: Hide 0, Reset 1
    return !r.overflowed();
}

bool Abilities::has(Ability a) const {
    bool v = false;
    const uint32_t bit = 1u << static_cast<int>(a);
    for (const AbilityLayer& l : layers)
        if (l.set & bit) v = (l.values & bit) != 0;
    return v;
}

bool readUpdateAbilities(porta::ReadOnlyBinaryStream& r, Abilities& out) {
    out.target = static_cast<int64_t>(r.getUnsignedInt64());
    out.playerPermissions = static_cast<int8_t>(r.getByte());
    out.commandPermissions = r.getByte();
    const uint32_t n = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < n && !r.overflowed(); ++i) {
        AbilityLayer l;
        l.type = r.getUnsignedShort();
        l.set = r.getUnsignedInt();
        l.values = r.getUnsignedInt();
        l.flySpeed = r.getFloat();
        l.verticalFlySpeed = r.getFloat();
        l.walkSpeed = r.getFloat();
        out.layers.push_back(l);
    }
    return !r.overflowed();
}

bool readUpdateAdventureSettings(porta::ReadOnlyBinaryStream& r, AdventureSettings& out) {
    out.noPvM = r.getBool();
    out.noMvP = r.getBool();
    out.immutableWorld = r.getBool();
    out.showNameTags = r.getBool();
    out.autoJump = r.getBool();
    return !r.overflowed();
}

bool readSkin(porta::ReadOnlyBinaryStream& r, Skin& s) {
    // SerializedSkin (field by field from a captured PlayerList entry, which decodes exactly):
    // strings and byte arrays are uvarint-length prefixed, sizes u32, counts uvarints. A piece's tint
    // is its type's name and always four colours, with no count.
    constexpr int kPieceTintColours = 4;
    s.id = r.getString();
    s.resourcePatch = r.getString();
    s.width = r.getUnsignedInt();
    s.height = r.getUnsignedInt();
    s.image = r.getString();
    const uint32_t animations = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < animations && !r.overflowed(); ++i) {
        (void)r.getUnsignedInt(); // width
        (void)r.getUnsignedInt(); // height
        (void)r.getString();      // image
        (void)r.getUnsignedVarInt(); // AnimatedTextureType
        (void)r.getFloat();          // frames
        (void)r.getUnsignedVarInt(); // AnimationExpression
    }
    s.capeWidth = r.getUnsignedInt();
    s.capeHeight = r.getUnsignedInt();
    s.capeImage = r.getString();
    s.geometry = r.getString();
    (void)r.getString(); // geometry min engine version
    (void)r.getString(); // animation data
    s.capeId = r.getString();
    s.fullId = r.getString();
    s.armSize = r.getByte();
    (void)r.getUnsignedInt(); // skin colour
    const uint32_t pieces = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < pieces && !r.overflowed(); ++i) {
        (void)r.getString();         // piece id
        (void)r.getUnsignedInt();    // PieceType
        (void)r.getUnsignedInt64();  // pack id (UUID)
        (void)r.getUnsignedInt64();
        (void)r.getBool();           // default piece
        (void)r.getString();         // product id
    }
    const uint32_t tints = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < tints && !r.overflowed(); ++i) {
        (void)r.getString(); // the piece type, by name ("hair")
        for (int c = 0; c < kPieceTintColours; ++c) (void)r.getUnsignedInt();
    }
    (void)r.getBool(); // premium
    s.persona = r.getBool();
    (void)r.getBool(); // persona cape on classic skin
    (void)r.getBool(); // primary user
    (void)r.getBool(); // overrides player appearance
    (void)r.getString(); // TrustedSkinFlag ("true" / "false" / "unset")
    (void)r.getString(); // profile hash
    return !r.overflowed();
}

bool readPlayerList(porta::ReadOnlyBinaryStream& r, std::vector<PlayerListEntry>& out) {
    constexpr uint32_t kPlayerListAdd = 1;
    const uint32_t n = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < n && !r.overflowed(); ++i) {
        // An entry is a union: which kind (Remove 0, Add 1), then the kind's own action byte, which
        // says the same again and isn't needed.
        PlayerListEntry e;
        e.add = r.getUnsignedVarInt() == kPlayerListAdd;
        (void)r.getByte();
        e.uuidHigh = r.getUnsignedInt64();
        e.uuidLow = r.getUnsignedInt64();
        if (e.add) {
            e.uniqueId = r.getVarInt64();
            e.name = r.getString();
            e.xuid = r.getString();
            e.playFabId = r.getString();
            e.platformId = r.getString();
            e.buildPlatform = static_cast<int32_t>(r.getUnsignedInt());
            if (!readSkin(r, e.skin)) return false;
            e.teacher = r.getBool();
            e.host = r.getBool();
            e.subClient = r.getBool();
            e.color = r.getUnsignedInt();
        }
        out.push_back(std::move(e));
    }
    return !r.overflowed();
}

bool readPlayerSkin(porta::ReadOnlyBinaryStream& r, PlayerSkinChange& out) {
    out.uuidHigh = r.getUnsignedInt64();
    out.uuidLow = r.getUnsignedInt64();
    if (!readSkin(r, out.skin)) return false;

    (void)r.getString(); // the new skin's localised name
    (void)r.getString(); // the old one's
    return !r.overflowed();
}

bool readAvailableCommands(porta::ReadOnlyBinaryStream& r, std::vector<CommandInfo>& out,
                           std::map<std::string, std::vector<std::string>>* softEnums) {
    struct SoftRef {
        size_t command, overload, param;
        uint32_t index;
    };
    std::vector<SoftRef> softRefs; // soft enum parameters, named once the soft enums (read last) are
    std::vector<std::string> values, postfixes;
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) values.push_back(r.getString());
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i)
        (void)r.getString(); // chained subcommand values
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) postfixes.push_back(r.getString());
    struct Enum {
        std::string name;
        std::vector<std::string> values;
    };
    std::vector<Enum> enums;
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
        Enum e;
        e.name = r.getString();
        for (uint32_t m = r.getUnsignedVarInt(), k = 0; k < m && !r.overflowed(); ++k) {
            const uint32_t v = r.getUnsignedInt();
            if (v < values.size()) e.values.push_back(values[v]);
        }
        enums.push_back(std::move(e));
    }
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) { // chained subcommand data
        (void)r.getString();
        for (uint32_t m = r.getUnsignedVarInt(), k = 0; k < m && !r.overflowed(); ++k) {
            (void)r.getUnsignedVarInt();
            (void)r.getUnsignedVarInt();
        }
    }
    // The basic argument types, by the low bits of a parameter's symbol (when it's neither an enum,
    // a soft enum nor a postfix): the common ones by name, the rest "value".
    auto basic = [](uint32_t t) -> std::string {
        switch (t) {
        case 1: return "int";
        case 3: return "float";
        case 4: return "value";
        case 5: return "wildcard int";
        case 6: return "operator";
        case 7: return "compare operator";
        case 8: return "target";
        case 10: return "wildcard target";
        case 17: return "filepath";
        case 23: return "int range";
        default: return "value";
        }
    };
    std::vector<int32_t> aliasEnums;
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
        CommandInfo c;
        c.name = r.getString();
        c.description = r.getString();
        (void)r.getUnsignedShort(); // flags
        c.permission = r.getString();
        aliasEnums.push_back(r.getInt());
        for (uint32_t m = r.getUnsignedVarInt(), k = 0; k < m && !r.overflowed(); ++k) (void)r.getUnsignedInt();
        for (uint32_t o = r.getUnsignedVarInt(), k = 0; k < o && !r.overflowed(); ++k) {
            (void)r.getBool(); // chaining
            std::vector<CommandParam> params;
            for (uint32_t p = r.getUnsignedVarInt(), q = 0; q < p && !r.overflowed(); ++q) {
                CommandParam param;
                param.name = r.getString();
                const uint32_t symbol = r.getUnsignedInt();
                param.optional = r.getBool();
                (void)r.getByte(); // options
                const uint32_t index = symbol & 0xFFFF;
                if ((symbol & 0x200000) && index < enums.size()) { // an enum
                    param.type = enums[index].name;
                    param.values = enums[index].values;
                } else if (symbol & 0x4000000) {                   // a postfix (e.g. 3L)
                    param.type = index < postfixes.size() ? "int" + postfixes[index] : "int";
                } else if (symbol & 0x1000000) {                   // a soft enum
                    param.type = "string";
                    softRefs.push_back({out.size(), c.overloads.size(), params.size(), index});
                } else {
                    param.type = basic(index);
                }
                params.push_back(std::move(param));
            }
            c.overloads.push_back(std::move(params));
        }
        out.push_back(std::move(c));
    }
    for (size_t i = 0; i < out.size(); ++i) // the alias enum's values other than the name itself
        if (aliasEnums[i] >= 0 && static_cast<size_t>(aliasEnums[i]) < enums.size())
            for (const std::string& v : enums[static_cast<size_t>(aliasEnums[i])].values)
                if (v != out[i].name) out[i].aliases.push_back(v);
    std::vector<std::string> softNames;
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) { // soft enums
        std::string name = r.getString();
        std::vector<std::string> values;
        for (uint32_t m = r.getUnsignedVarInt(), k = 0; k < m && !r.overflowed(); ++k) values.push_back(r.getString());
        if (softEnums) (*softEnums)[name] = std::move(values);
        softNames.push_back(std::move(name));
    }
    for (const SoftRef& s : softRefs)
        if (s.index < softNames.size()) {
            CommandParam& p = out[s.command].overloads[s.overload][s.param];
            p.softEnum = p.type = softNames[s.index];
        }
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) { // constraints
        (void)r.getUnsignedInt();
        (void)r.getUnsignedInt();
        for (uint32_t m = r.getUnsignedVarInt(), k = 0; k < m && !r.overflowed(); ++k) (void)r.getByte();
    }
    return !r.overflowed();
}

bool readLevelEvent(porta::ReadOnlyBinaryStream& r, LevelEvent& out) {
    out.event = r.getVarInt();
    out.position = {r.getFloat(), r.getFloat(), r.getFloat()};
    out.data = r.getVarInt();
    return !r.overflowed();
}

bool readBiomeDefinitionList(porta::ReadOnlyBinaryStream& r, std::vector<BiomeDefinition>& out) {
    std::vector<uint16_t> nameIndex;
    const uint32_t n = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < n && !r.overflowed(); ++i) {
        nameIndex.push_back(r.getUnsignedShort());
        BiomeDefinition& d = out.emplace_back();
        const uint16_t id = r.getUnsignedShort();
        if (id != 0xFFFF) d.id = id;
        d.temperature = r.getFloat();
        d.downfall = r.getFloat();
        d.foliageSnow = r.getFloat();
        d.depth = r.getFloat();
        d.scale = r.getFloat();
        d.mapWaterColor = r.getInt();
        d.rain = r.getBool();
        if (r.getBool())
            for (uint32_t t = r.getUnsignedVarInt(), k = 0; k < t && !r.overflowed(); ++k) (void)r.getUnsignedShort();
        if (r.getBool()) return false; // client-side generation data
    }
    std::vector<std::string> strings;
    for (uint32_t s = r.getUnsignedVarInt(), i = 0; i < s && !r.overflowed(); ++i) strings.push_back(r.getString());
    if (r.overflowed()) return false;
    for (size_t i = 0; i < out.size(); ++i) {
        if (nameIndex[i] >= strings.size()) return false;
        out[i].name = strings[nameIndex[i]];
    }
    return true;
}

bool readPlayerFog(porta::ReadOnlyBinaryStream& r, std::vector<std::string>& out) {
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) out.push_back(r.getString());
    return !r.overflowed();
}

bool readUpdateSoftEnum(porta::ReadOnlyBinaryStream& r, SoftEnumUpdate& out) {
    out.name = r.getString();
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) out.values.push_back(r.getString());
    out.type = r.getByte();
    return !r.overflowed();
}

bool readItemInstance(porta::ReadOnlyBinaryStream& r, ItemInstance& out) {
    out.id = r.getVarInt();
    out.count = r.getUnsignedShort();
    out.aux = r.getUnsignedVarInt();
    out.blockRuntimeId = static_cast<int32_t>(r.getUnsignedVarInt());
    out.userData = r.getString();
    return !r.overflowed();
}

ItemStack stackOf(const ItemInstance& item, int count) {
    ItemStack stack;
    stack.id = item.id;
    stack.count = static_cast<uint16_t>(count);
    stack.aux = item.aux;
    stack.blockRuntimeId = item.blockRuntimeId;
    stack.userData = item.userData;
    stack.raw = writeItemStack(stack);
    return stack;
}

namespace {

void readIngredient(porta::ReadOnlyBinaryStream& r, RecipeIngredient& g) {
    const uint32_t type = r.getUnsignedVarInt(); // 0 empty, 1 item name, 2 MoLang, 3 item tag
    if (type == 0) {
        g.aux = r.getVarInt();
    } else {
        // The descriptor's kind by its key: "name" an item, "item_tag" a tag (both then carry a
        // data value).
        const std::string key = r.getString();
        g.item = r.getString();
        g.isTag = key == "item_tag" || type == 3;
        if (type == 1) g.aux = r.getVarInt();
        else if (type == 2) (void)r.getUnsignedShort(); // MoLang version
    }
    g.count = r.getVarInt();
}

void readUnlock(porta::ReadOnlyBinaryStream& r) {
    // Optional, and its list of ingredients optional within it.
    if (!r.getBool()) return;
    (void)r.getVarInt(); // context
    if (!r.getBool()) return;
    RecipeIngredient g;
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) readIngredient(r, g);
}

bool readRecipe(porta::ReadOnlyBinaryStream& r, Recipe& rc, bool shaped) {
    rc.shaped = shaped;
    rc.id = r.getString();
    if (shaped) {
        rc.width = r.getVarInt();
        rc.height = r.getVarInt();
    }
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
        RecipeIngredient g;
        readIngredient(r, g);
        rc.ingredients.push_back(std::move(g));
    }
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
        ItemInstance it;
        readItemInstance(r, it);
        rc.results.push_back(it);
    }
    (void)r.getUnsignedInt64(); // UUID
    (void)r.getUnsignedInt64();
    rc.tag = r.getString();
    (void)r.getVarInt(); // priority
    if (shaped) (void)r.getBool(); // assume symmetry
    readUnlock(r);
    rc.netId = r.getUnsignedVarInt();
    return !r.overflowed();
}

} // namespace

bool readCraftingData(porta::ReadOnlyBinaryStream& r, std::vector<Recipe>& out, bool& clear) {
    for (int kind = 0; kind < 2; ++kind) // shaped, shapeless
        for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
            Recipe rc;
            if (!readRecipe(r, rc, kind == 0)) return false;
            out.push_back(std::move(rc));
        }
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) { // multi recipes
        (void)r.getUnsignedInt64();
        (void)r.getUnsignedInt64();
        (void)r.getUnsignedVarInt();
    }
    for (int kind = 0; kind < 3; ++kind) // user-data shapeless, chemistry shapeless, chemistry shaped
        for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
            Recipe rc;
            if (!readRecipe(r, rc, kind == 2)) return false;
            out.push_back(std::move(rc));
        }
    for (int kind = 0; kind < 2; ++kind) // smithing transform, smithing trim
        for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
            Recipe rc;
            rc.id = r.getString();
            for (int k = 0; k < 3; ++k) {
                RecipeIngredient g;
                readIngredient(r, g);
                rc.ingredients.push_back(std::move(g));
            }
            if (kind == 0) {
                ItemInstance it;
                readItemInstance(r, it);
                rc.results.push_back(it);
            }
            rc.tag = r.getString();
            rc.netId = r.getUnsignedVarInt();
            out.push_back(std::move(rc));
        }
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) // potion mixes
        for (int k = 0; k < 6; ++k) (void)r.getVarInt();
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) // container mixes
        for (int k = 0; k < 3; ++k) (void)r.getVarInt();
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) { // material reducers
        (void)r.getVarInt();
        for (uint32_t m = r.getUnsignedVarInt(), k = 0; k < m && !r.overflowed(); ++k) {
            (void)r.getVarInt();
            (void)r.getVarInt();
        }
    }
    clear = r.getBool();
    return !r.overflowed();
}

bool readCreativeContent(porta::ReadOnlyBinaryStream& r, std::vector<CreativeItem>& out) {
    std::vector<CreativeCategory> groupCategories;
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
        groupCategories.push_back(static_cast<CreativeCategory>(r.getByte()));
        (void)r.getString(); // name
        ItemInstance icon;
        readItemInstance(r, icon);
    }

    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
        CreativeItem c;
        c.netId = r.getUnsignedVarInt();
        readItemInstance(r, c.item);
        c.group = r.getUnsignedVarInt();
        if (c.group < groupCategories.size()) c.category = groupCategories[c.group];
        out.push_back(std::move(c));
    }
    return !r.overflowed();
}

bool readTrimData(porta::ReadOnlyBinaryStream& r, TrimData& out) {
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
        std::string item = r.getString();
        out.patterns.emplace_back(std::move(item), r.getString());
    }
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
        std::array<std::string, 3> m;
        for (std::string& s : m) s = r.getString();
        out.materials.push_back(std::move(m));
    }
    return !r.overflowed();
}

bool readGameRules(porta::ReadOnlyBinaryStream& r, std::vector<GameRule>& out) {
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
        GameRule g;
        // A rule's name is one whatever its case ("doDayLightCycle", "dodaylightcycle"): kept lower.
        g.name = r.getString();
        for (char& ch : g.name) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        (void)r.getBool(); // editable
        g.type = static_cast<int>(r.getUnsignedVarInt());
        if (g.type == 1) g.boolValue = r.getBool();
        else if (g.type == 2) g.intValue = static_cast<int32_t>(r.getUnsignedInt()); // four bytes, as it is
        else if (g.type == 3) g.floatValue = r.getFloat();
        out.push_back(std::move(g));
    }
    return !r.overflowed();
}

bool readSyncWorldClocks(porta::ReadOnlyBinaryStream& r, WorldClockSync& out) {
    constexpr uint32_t kMaxEntries = 256; // the most a server may send of clocks, or of a clock's markers
    out.kind = static_cast<WorldClockSync::Kind>(r.getUnsignedVarInt());
    if (out.kind != WorldClockSync::Kind::State && out.kind != WorldClockSync::Kind::Registry) return !r.overflowed();

    const uint32_t count = r.getUnsignedVarInt();
    if (count > kMaxEntries) return false;
    for (uint32_t i = 0; i < count && !r.overflowed(); ++i) {
        WorldClock clock;
        clock.id = r.getUnsignedVarInt64();
        if (out.kind == WorldClockSync::Kind::Registry) clock.name = r.getString();
        clock.time = r.getVarInt();
        clock.isPaused = r.getBool();
        // A registered clock's named times of day (sunrise, night ...): read past.
        const uint32_t markers = out.kind == WorldClockSync::Kind::Registry ? r.getUnsignedVarInt() : 0;
        if (markers > kMaxEntries) return false;
        for (uint32_t m = 0; m < markers && !r.overflowed(); ++m) {
            (void)r.getUnsignedVarInt64(); // id
            (void)r.getString();           // name
            (void)r.getVarInt();           // time
            (void)r.getUnsignedInt();      // period
        }
        out.clocks.push_back(std::move(clock));
    }
    return !r.overflowed();
}

bool readSetDisplayObjective(porta::ReadOnlyBinaryStream& r, SetDisplayObjective& out) {
    out.slot = r.getString();
    out.objective = r.getString();
    out.displayName = r.getString();
    out.criteria = r.getString();
    out.sortOrder = r.getVarInt();
    return !r.overflowed();
}

bool readRemoveObjective(porta::ReadOnlyBinaryStream& r, std::string& out) {
    out = r.getString();
    return !r.overflowed();
}

bool readSetScore(porta::ReadOnlyBinaryStream& r, std::vector<ScoreEntry>& out) {
    // Each entry is a union: its control id (which kind), then the kind's fields, starting with its
    // action — the kind again, as a string ("remove", "changeplayer", "changeentity",
    // "changefakeplayer") — and the scoreboard id.
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
        const uint32_t kind = r.getUnsignedVarInt();
        if (kind > 3) return false;
        ScoreEntry e;
        e.action = static_cast<ScoreEntry::Action>(kind);
        (void)r.getString(); // the action
        e.id = r.getVarInt64();
        if (e.action == ScoreEntry::Action::Remove) {
            e.allObjectives = !r.getBool(); // the objective, if only its score goes
            if (!e.allObjectives) e.objective = r.getString();
        } else {
            e.objective = r.getString();
            e.score = r.getInt();
            if (e.action == ScoreEntry::Action::ChangeFakePlayer) e.fakeName = r.getString();
            else e.uniqueId = r.getVarInt64();
        }
        out.push_back(std::move(e));
    }
    return !r.overflowed();
}

bool readSetScoreboardIdentity(porta::ReadOnlyBinaryStream& r, bool& remove, std::vector<ScoreboardIdentity>& out) {
    remove = r.getByte() == 1; // Update 0, Remove 1
    for (uint32_t n = r.getUnsignedVarInt(), i = 0; i < n && !r.overflowed(); ++i) {
        ScoreboardIdentity e;
        e.id = r.getVarInt64();
        if (r.getBool()) e.player = r.getVarInt64();
        out.push_back(e);
    }
    return !r.overflowed();
}

bool readRespawn(porta::ReadOnlyBinaryStream& r, Respawn& out) {
    out.position.x = r.getFloat();
    out.position.y = r.getFloat();
    out.position.z = r.getFloat();
    out.state = static_cast<RespawnState>(r.getByte());
    out.runtimeId = r.getUnsignedVarInt64();
    return !r.overflowed();
}

std::string writeRespawn(const Respawn& p) {
    porta::BinaryStream w;
    w.writeFloat(p.position.x);
    w.writeFloat(p.position.y);
    w.writeFloat(p.position.z);
    w.writeByte(static_cast<uint8_t>(p.state));
    w.writeUnsignedVarInt64(p.runtimeId);
    return w.take();
}

bool readModalFormRequest(porta::ReadOnlyBinaryStream& r, ModalFormRequest& out) {
    out.id = r.getUnsignedVarInt();
    out.json = r.getString();
    return !r.overflowed();
}

std::string writeModalFormResponse(uint32_t id, const std::optional<std::string>& json,
                                   std::optional<FormCancelReason> cancel) {
    // The id, then the response and the cancel reason, each present? + value.
    porta::BinaryStream w;
    w.writeUnsignedVarInt(id);
    w.writeBool(json.has_value());
    if (json) w.writeString(*json);
    w.writeBool(cancel.has_value());
    if (cancel) w.writeByte(static_cast<uint8_t>(*cancel));
    return w.take();
}

std::string writePlayerAction(uint64_t runtimeId, int32_t action) {
    // runtime id, action, block position, result position, face (all zero here).
    porta::BinaryStream w;
    w.writeUnsignedVarInt64(runtimeId);
    w.writeVarInt(action);
    for (int i = 0; i < 6; ++i) w.writeVarInt(0);
    w.writeVarInt(0);
    return w.take();
}

} // namespace navigli
