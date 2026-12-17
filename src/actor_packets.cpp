#include "navigli/actor_packets.hpp"

namespace navigli {

namespace {

porta::Vec3 readVec3(porta::ReadOnlyBinaryStream& r) {
    const float x = r.getFloat(), y = r.getFloat(), z = r.getFloat();
    return {x, y, z};
}

// A compressed angle byte (MoveActor*): 256 steps per turn.
float angleByte(uint8_t b) { return b * (360.0f / 256.0f); }

void readDataList(porta::ReadOnlyBinaryStream& r, std::vector<ActorDataItem>& out) {
    const uint32_t count = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < count && !r.overflowed(); ++i) {
        ActorDataItem d;
        d.key = r.getUnsignedVarInt();
        d.type = static_cast<ActorDataType>(r.getUnsignedVarInt());
        // The value is a tagged variant that names its type again.
        if (r.getUnsignedVarInt() != static_cast<uint32_t>(d.type)) return;
        switch (d.type) {
        case ActorDataType::Byte: d.i = r.getByte(); break;
        case ActorDataType::Short: d.i = static_cast<int16_t>(r.getUnsignedShort()); break;
        case ActorDataType::Int: d.i = r.getVarInt(); break;
        case ActorDataType::Float: d.f = r.getFloat(); break;
        case ActorDataType::String: d.s = r.getString(); break;
        case ActorDataType::Compound: d.nbt = Nbt::readNetwork(r); break;
        case ActorDataType::Pos: {
            const int x = r.getVarInt(), y = r.getVarInt(), z = r.getVarInt();
            d.v = {static_cast<float>(x), static_cast<float>(y), static_cast<float>(z)};
            break;
        }
        case ActorDataType::Int64: d.i = r.getVarInt64(); break;
        case ActorDataType::Vec3: d.v = readVec3(r); break;
        default: return; // unknown type: the rest can't be framed
        }
        out.push_back(std::move(d));
    }
}

void readProperties(porta::ReadOnlyBinaryStream& r, ActorPropertyValues& out) {
    const uint32_t ints = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < ints && !r.overflowed(); ++i) {
        const uint32_t index = r.getUnsignedVarInt();
        out.ints.emplace_back(index, r.getVarInt());
    }
    const uint32_t floats = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < floats && !r.overflowed(); ++i) {
        const uint32_t index = r.getUnsignedVarInt();
        out.floats.emplace_back(index, r.getFloat());
    }
}

} // namespace

bool readAddItemActor(porta::ReadOnlyBinaryStream& r, AddItemActor& out) {
    out.uniqueId = r.getVarInt64();
    out.runtimeId = r.getUnsignedVarInt64();
    readItemStack(r, out.item);
    out.position = readVec3(r);
    out.velocity = readVec3(r);
    readDataList(r, out.data);
    out.fromFishing = r.getBool();
    return !r.overflowed();
}

bool readTakeItemActor(porta::ReadOnlyBinaryStream& r, TakeItemActor& out) {
    out.item = r.getUnsignedVarInt64();
    out.collector = r.getUnsignedVarInt64();
    return !r.overflowed();
}

bool readAddActor(porta::ReadOnlyBinaryStream& r, AddActor& out) {
    out.uniqueId = r.getVarInt64();
    out.runtimeId = r.getUnsignedVarInt64();
    out.type = r.getString();
    out.position = readVec3(r);
    out.velocity = readVec3(r);
    out.pitch = r.getFloat();
    out.yaw = r.getFloat();
    out.headYaw = r.getFloat();
    out.bodyYaw = r.getFloat();
    const uint32_t attributes = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < attributes && !r.overflowed(); ++i) {
        ActorAttribute a;
        a.name = r.getString();
        a.min = r.getFloat();
        a.current = r.getFloat();
        a.max = r.getFloat();
        out.attributes.push_back(std::move(a));
    }
    readDataList(r, out.data);
    readProperties(r, out.properties);
    const uint32_t links = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < links && !r.overflowed(); ++i) readActorLink(r, out.links.emplace_back());
    return readOptionalPassengerOfBlock(r, out.passengerOfBlock);
}

bool readOptionalPassengerOfBlock(porta::ReadOnlyBinaryStream& r, std::optional<PassengerOfBlock>& out) {
    if (!r.getBool()) return !r.overflowed();

    PassengerOfBlock seat;
    seat.x = r.getVarInt();
    seat.y = r.getVarInt();
    seat.z = r.getVarInt();
    seat.offset = readVec3(r);
    seat.rotationDegrees = r.getFloat();
    seat.rotationLimitDegrees = r.getFloat();
    seat.pose = static_cast<PassengerOfBlock::Pose>(r.getByte());
    if (r.overflowed()) return false;

    out = seat;
    return true;
}

bool readActorLink(porta::ReadOnlyBinaryStream& r, ActorLink& out) {
    out.vehicle = r.getVarInt64();
    out.rider = r.getVarInt64();
    out.type = r.getByte();
    out.immediate = r.getBool();
    out.riderInitiated = r.getBool();
    out.vehicleAngularVelocity = r.getFloat();
    return !r.overflowed();
}

bool readAddPlayer(porta::ReadOnlyBinaryStream& r, AddPlayer& out) {
    out.uuidHigh = r.getUnsignedInt64(); // mce::UUID: most, then least significant bits
    out.uuidLow = r.getUnsignedInt64();
    out.name = r.getString();
    out.runtimeId = r.getUnsignedVarInt64();
    (void)r.getString(); // platform chat id
    out.position = readVec3(r);
    out.velocity = readVec3(r);
    out.pitch = r.getFloat();
    out.yaw = r.getFloat();
    out.headYaw = r.getFloat();
    readItemStack(r, out.carried);
    out.gameType = r.getVarInt();
    readDataList(r, out.data);
    readProperties(r, out.properties);
    Abilities abilities; // SerializedAbilitiesData: its target is the player's unique id
    readUpdateAbilities(r, abilities);
    out.uniqueId = abilities.target;
    const uint32_t links = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < links && !r.overflowed(); ++i) readActorLink(r, out.links.emplace_back());
    if (!readOptionalPassengerOfBlock(r, out.passengerOfBlock)) return false;
    (void)r.getString();      // device id
    (void)r.getUnsignedInt(); // build platform
    return !r.overflowed();
}

bool readMoveActorAbsolute(porta::ReadOnlyBinaryStream& r, MoveActor& out) {
    out.runtimeId = r.getUnsignedVarInt64();
    const uint8_t header = r.getByte(); // 1 on ground, 2 teleport, 4 force move
    const porta::Vec3 p = readVec3(r);
    out.x = p.x;
    out.y = p.y;
    out.z = p.z;
    out.pitch = angleByte(r.getByte());
    out.yaw = angleByte(r.getByte());
    out.headYaw = angleByte(r.getByte());
    out.onGround = (header & 1) != 0;
    out.teleport = (header & 2) != 0;
    return !r.overflowed();
}

bool readMoveActorDelta(porta::ReadOnlyBinaryStream& r, MoveActor& out) {
    out.runtimeId = r.getUnsignedVarInt64();
    // Only what changed is sent: each coordinate and angle follows a byte saying whether it is there.
    if (r.getBool()) out.x = r.getFloat();
    if (r.getBool()) out.y = r.getFloat();
    if (r.getBool()) out.z = r.getFloat();
    if (r.getBool()) out.pitch = angleByte(r.getByte());
    if (r.getBool()) out.yaw = angleByte(r.getByte());
    if (r.getBool()) out.headYaw = angleByte(r.getByte());

    out.onGround = r.getBool();
    out.teleport = r.getBool(); // placed without easing
    (void)r.getBool();          // the same, for an actor this client moves itself
    (void)r.getBool();          // finish the move in progress first
    out.ticksToNextMove = static_cast<uint32_t>(r.getUnsignedVarInt64());
    return !r.overflowed();
}

bool readActorMotion(porta::ReadOnlyBinaryStream& r, ActorMotion& out) {
    out.runtimeId = r.getUnsignedVarInt64();
    out.motion = readVec3(r);
    out.inputTick = r.getUnsignedVarInt64();
    return !r.overflowed();
}

bool readActorEvent(porta::ReadOnlyBinaryStream& r, ActorEventPacket& out) {
    out.runtimeId = r.getUnsignedVarInt64();
    out.event = r.getByte();
    out.data = r.getVarInt();
    if (r.getBool()) (void)readVec3(r); // fire at position (optional)
    return !r.overflowed();
}

bool readActorData(porta::ReadOnlyBinaryStream& r, ActorData& out) {
    out.runtimeId = r.getUnsignedVarInt64();
    readDataList(r, out.data);
    readProperties(r, out.properties);
    (void)r.getUnsignedVarInt64(); // tick
    return !r.overflowed();
}

bool readRemoveActor(porta::ReadOnlyBinaryStream& r, int64_t& uniqueId) {
    uniqueId = r.getVarInt64();
    return !r.overflowed();
}

bool readActorPropertyDefinitions(porta::ReadOnlyBinaryStream& r, ActorPropertyDefinitions& out) {
    const Nbt root = Nbt::readNetwork(r);
    return actorPropertyDefinitionsFromNbt(root, out) && !r.overflowed();
}

bool actorPropertyDefinitionsFromNbt(const Nbt& root, ActorPropertyDefinitions& out) {
    // {type: "<actor id>", properties: [{name, type (0 int, 1 float, 2 bool, 3 enum), enum?: [...]}]}
    if (!root.isCompound()) return false;
    out.type = root.str("type");
    if (const Nbt* props = root.get("properties"))
        for (const Nbt& p : props->list) {
            ActorPropertyDefinitions::Property d;
            d.name = p.str("name");
            d.kind = static_cast<int>(p.num("type"));
            if (const Nbt* values = p.get("enum"))
                for (const Nbt& v : values->list) d.enumValues.push_back(v.s);
            out.properties.push_back(std::move(d));
        }
    return true;
}

bool readAnimateEntity(porta::ReadOnlyBinaryStream& r, AnimateEntity& out) {
    out.animation = r.getString();
    out.nextState = r.getString();
    out.stopExpression = r.getString();
    (void)r.getInt(); // stop expression MoLang version
    out.controller = r.getString();
    out.blendOutTime = r.getFloat();
    const uint32_t count = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < count && !r.overflowed(); ++i) out.runtimeIds.push_back(r.getUnsignedVarInt64());
    return !r.overflowed();
}

} // namespace navigli
