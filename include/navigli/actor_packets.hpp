// Actor (entity) packets as a server sends them: spawns, moves, motion, synced data and entity
// properties, and server-driven animations. Payloads only (after the packet header); layouts per
// the protocol docs for the pinned protocol (AddActor, MoveActorAbsolute, SetActorMotion,
// SetActorData, RemoveActor, SyncActorProperty, AnimateEntity) and MoveActorDelta's flag-gated
// wire form.
#pragma once
#include "navigli/game_packets.hpp"
#include "navigli/nbt.hpp"
#include "porta/binary_stream.hpp"
#include "porta/vec.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace navigli {

// Synced actor data keys the client uses (SynchedActorData ids).
enum ActorDataKey : uint32_t {
    kActorDataFlags = 0,
    kActorDataVariant = 2,
    kActorDataColor = 3, // a dye's index: a sheep's wool, a collar
    kActorDataName = 4,
    kActorDataTarget = 6, // the unique id of the actor it is after
    kActorDataCarriedBlock = 23,      // an enderman's: the block's runtime id
    kActorDataScale = 38,
    kActorDataInvulnerableTicks = 48, // a wither's, counting down as it spawns
    kActorDataFuseTicks = 55,         // primed TNT's
    // A panda's sitting and lying amounts, 0 to 1, each with its value a tick ago (floats).
    kActorDataSittingAmount = 89,
    kActorDataSittingAmountPrevious = 90,
    kActorDataLayingAmount = 93,
    kActorDataLayingAmountPrevious = 94,
    kActorDataMarkVariant = 43,
    kActorDataWidth = 53,
    kActorDataHeight = 54,
    // A rider's seat (synched data):
    // its offset from the vehicle (a porta::Vec3, turned with the vehicle's yaw), whether the seat locks the
    // rider's body yaw to the vehicle's, the yaw range it may turn within, and the yaw offset.
    kActorDataSeatOffset = 56,
    kActorDataSeatLockRotation = 57,
    kActorDataSeatLockDegrees = 58,
    kActorDataSeatRotationOffset = 60,
};

// Data item value types.
enum class ActorDataType : uint32_t { Byte, Short, Int, Float, String, Compound, Pos, Int64, Vec3 };

struct ActorDataItem {
    uint32_t key = 0;
    ActorDataType type = ActorDataType::Byte;
    int64_t i = 0;   // Byte / Short / Int / Int64
    float f = 0;     // Float
    std::string s;   // String
    porta::Vec3 v{0, 0, 0}; // porta::Vec3, or Pos (as floats)
    Nbt nbt;         // Compound
};

// Entity property values (PropertySyncData): index into the type's synced property list.
struct ActorPropertyValues {
    std::vector<std::pair<uint32_t, int32_t>> ints; // int / bool / enum (enum value index)
    std::vector<std::pair<uint32_t, float>> floats;
};

struct ActorAttribute {
    std::string name;
    float min = 0, current = 0, max = 0;
};

// ActorLink: actor B riding actor A (a SetActorLink, or AddActor / AddPlayer's links); type 0 the link
// ended, 1 B drives A, 2 B is a passenger. Both by unique id.
struct ActorLink {
    int64_t vehicle = 0, rider = 0;
    uint8_t type = 0;
    bool immediate = false, riderInitiated = false;
    float vehicleAngularVelocity = 0;
};
bool readActorLink(porta::ReadOnlyBinaryStream& r, ActorLink& out);

// An actor riding a block (a seat): the block, the actor's offset from it, the way it faces and how
// far it may turn from that (degrees), and its pose.
struct PassengerOfBlock {
    enum class Pose : uint8_t { Standing = 0, Riding = 1, Laying = 2 };
    int32_t x = 0, y = 0, z = 0;
    porta::Vec3 offset{0, 0, 0};
    float rotationDegrees = 0, rotationLimitDegrees = 0;
    Pose pose = Pose::Standing;
};
// The optional an AddActor / AddPlayer carries it in: a presence byte, then the value.
bool readOptionalPassengerOfBlock(porta::ReadOnlyBinaryStream& r, std::optional<PassengerOfBlock>& out);

struct AddActor {
    int64_t uniqueId = 0;
    uint64_t runtimeId = 0;
    std::string type; // "minecraft:pig", "example:mob"
    porta::Vec3 position{0, 0, 0}, velocity{0, 0, 0};
    float pitch = 0, yaw = 0, headYaw = 0, bodyYaw = 0;
    std::vector<ActorAttribute> attributes;
    std::vector<ActorDataItem> data;
    ActorPropertyValues properties;
    std::vector<ActorLink> links;
    std::optional<PassengerOfBlock> passengerOfBlock;
};

// AddPlayer: another player (the local one never gets one): its UUID (PlayerList's key, for the
// skin), name, runtime id, position (at eye height, as players' positions are), rotation, held item
// and synced data. Its unique id is the abilities' target.
struct AddPlayer {
    uint64_t uuidHigh = 0, uuidLow = 0;
    std::string name;
    uint64_t runtimeId = 0;
    int64_t uniqueId = 0;
    porta::Vec3 position{0, 0, 0}, velocity{0, 0, 0};
    float pitch = 0, yaw = 0, headYaw = 0;
    ItemStack carried;
    int32_t gameType = 0;
    std::vector<ActorDataItem> data;
    ActorPropertyValues properties;
    std::vector<ActorLink> links;
    std::optional<PassengerOfBlock> passengerOfBlock;
};
bool readAddPlayer(porta::ReadOnlyBinaryStream& r, AddPlayer& out);

// AddItemActor: a dropped item and the stack it carries.
struct AddItemActor {
    int64_t uniqueId = 0;
    uint64_t runtimeId = 0;
    ItemStack item;
    porta::Vec3 position{0, 0, 0}, velocity{0, 0, 0};
    std::vector<ActorDataItem> data;
    bool fromFishing = false;
};

// TakeItemActor: `collector` picked the item up (it flies to them; RemoveActor follows).
struct TakeItemActor {
    uint64_t item = 0, collector = 0;
};

struct MoveActor {
    uint64_t runtimeId = 0;
    std::optional<float> x, y, z;           // absolute moves set all three
    std::optional<float> pitch, yaw, headYaw;
    bool onGround = false, teleport = false;
    uint32_t ticksToNextMove = 0; // how long the server expects before its next move of this actor (0: unsaid)
};

struct ActorMotion {
    uint64_t runtimeId = 0;
    porta::Vec3 motion{0, 0, 0};
    // For the player's own body: the last of its input ticks the server had made when it set the
    // motion (0 for any other actor).
    uint64_t inputTick = 0;
};

// ActorEvent: an entity event (ActorEvent.json's order: 2 hurt, 3 death...).
struct ActorEventPacket {
    enum : uint8_t { Jump = 1, Hurt = 2, Death = 3, ShakeDry = 8, EatGrass = 10, ArrowShake = 39 };
    uint64_t runtimeId = 0;
    uint8_t event = 0;
    int32_t data = 0;
};

struct ActorData {
    uint64_t runtimeId = 0;
    std::vector<ActorDataItem> data;
    ActorPropertyValues properties;
};

// One entity type's client-synced properties (SyncActorProperty): their names in sync order.
struct ActorPropertyDefinitions {
    std::string type;
    struct Property {
        std::string name;
        int kind = 0; // 0 int, 1 float, 2 bool, 3 enum
        std::vector<std::string> enumValues;
    };
    std::vector<Property> properties;
};

struct AnimateEntity {
    std::string animation, nextState, stopExpression, controller;
    float blendOutTime = 0;
    std::vector<uint64_t> runtimeIds;
};

bool readAddActor(porta::ReadOnlyBinaryStream& r, AddActor& out);
bool readAddItemActor(porta::ReadOnlyBinaryStream& r, AddItemActor& out);
bool readTakeItemActor(porta::ReadOnlyBinaryStream& r, TakeItemActor& out);
bool readMoveActorAbsolute(porta::ReadOnlyBinaryStream& r, MoveActor& out);
bool readMoveActorDelta(porta::ReadOnlyBinaryStream& r, MoveActor& out);
bool readActorMotion(porta::ReadOnlyBinaryStream& r, ActorMotion& out);
bool readActorEvent(porta::ReadOnlyBinaryStream& r, ActorEventPacket& out);
bool readActorData(porta::ReadOnlyBinaryStream& r, ActorData& out);
bool readRemoveActor(porta::ReadOnlyBinaryStream& r, int64_t& uniqueId);
bool readActorPropertyDefinitions(porta::ReadOnlyBinaryStream& r, ActorPropertyDefinitions& out);
// The same {type, properties} compound, already read (StartGame's player property data names the
// player's properties this way; no SyncActorProperty follows for minecraft:player).
bool actorPropertyDefinitionsFromNbt(const Nbt& root, ActorPropertyDefinitions& out);
bool readAnimateEntity(porta::ReadOnlyBinaryStream& r, AnimateEntity& out);

} // namespace navigli
