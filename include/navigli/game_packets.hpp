// The player-facing game packets the client's HUD reads: the item registry (network item ids ->
// names), the player's inventory (InventoryContent / InventorySlot), attributes (health, hunger,
// experience), chat / system text, and the held slot (MobEquipment / PlayerHotbar). Payloads only;
// layouts per the protocol docs for the pinned protocol.
#pragma once
#include "navigli/nbt.hpp"
#include "porta/binary_stream.hpp"
#include "porta/vec.hpp"

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace navigli {

// A NetworkItemStackDescriptor: network item id (0 = empty), count, aux, the stack's net id (the
// server's, or a variant: see item_stack_request.hpp), block runtime id, user data (NBT, can-place-on
// / can-destroy lists). `raw` keeps its serialized bytes, to send the same stack back (MobEquipment);
// writeItemStack rebuilds them after a change.
struct ItemStack {
    int32_t id = 0;
    uint16_t count = 0;
    uint32_t aux = 0;
    int32_t netId = 0;
    int32_t blockRuntimeId = 0;
    std::string userData;
    std::string raw;
    bool empty() const { return id == 0 || count == 0; }
};
bool readItemStack(porta::ReadOnlyBinaryStream& r, ItemStack& out);
// The NBT in a stack's user data (a -1 marker, version 1, then little-endian NBT); empty when none.
Nbt itemUserNbt(const ItemStack& s);
// Its custom name (display.Name, with § codes); "" when it has none.
std::string itemCustomName(const ItemStack& s);
std::string writeItemStack(const ItemStack& s);
std::string emptyItemStackBytes();

struct ItemRegistryEntry {
    std::string name;
    int16_t id = 0;
    std::string icon; // a data-driven item's item_texture key (minecraft:icon); empty for vanilla
    int maxStack = 0; // a data-driven item's minecraft:max_stack_size (0: not given)
    std::string displayName; // a data-driven item's minecraft:display_name (a .lang key or text); "" none
    // minecraft:digger's destroy_speeds: a block name, or the tags its MoLang selector names
    // (q.any_tag('a', ...) / q.all_tags(...)), and the speed against it.
    struct Digger {
        std::string block;
        std::vector<std::string> anyTags, allTags;
        float speed = 1.0f;
    };
    std::vector<Digger> digger;
};
bool readItemRegistry(porta::ReadOnlyBinaryStream& r, std::vector<ItemRegistryEntry>& out);

// Container ids the HUD cares about (ui: the cursor is its slot 0).
enum : uint32_t { kContainerInventory = 0, kContainerOffhand = 119, kContainerArmor = 120, kContainerUi = 124 };

struct InventoryContent {
    uint32_t container = 0;
    uint8_t containerName = 0; // its FullContainerName enum (ContainerEnumName)
    std::vector<ItemStack> slots;
};

// ContainerOpen: the server opened a window — its id, ContainerType (0 a container: a chest, or an
// actor's inventory), the block it belongs to, or the actor (unique id; -1 when a block's).
struct ContainerOpen {
    uint8_t id = 0;
    int8_t type = 0;
    int32_t x = 0, y = 0, z = 0;
    int64_t actorUniqueId = -1;
};
bool readContainerOpen(porta::ReadOnlyBinaryStream& r, ContainerOpen& out);
bool readInventoryContent(porta::ReadOnlyBinaryStream& r, InventoryContent& out);

struct InventorySlot {
    uint32_t container = 0, slot = 0;
    ItemStack item;
};
bool readInventorySlot(porta::ReadOnlyBinaryStream& r, InventorySlot& out);
// InventoryTransaction from a server: the container slots an ordinary transaction changed (a picked-up
// item landing in the inventory), each with the stack it now holds. Other kinds of transaction, and
// the changes outside a container (the item leaving the world), give nothing.
bool readInventoryTransactionSlots(porta::ReadOnlyBinaryStream& r, std::vector<InventorySlot>& out);

struct Attribute {
    std::string name; // "minecraft:health", "minecraft:player.hunger", "minecraft:player.level", ...
    float min = 0, max = 0, current = 0;
};
bool readUpdateAttributes(porta::ReadOnlyBinaryStream& r, uint64_t& runtimeId, std::vector<Attribute>& out);

// TextPacketType: where a message goes. Chat for most; popup and tip show above the hotbar, a jukebox
// popup is the HUD's "now playing" line (#jukebox_text, which server packs also read as data), and the
// text object kinds carry a JSON raw text ({"rawtext": [...]}).
enum class TextType : int {
    Raw = 0,
    Chat = 1,
    Translate = 2,
    Popup = 3,
    JukeboxPopup = 4,
    Tip = 5,
    SystemMessage = 6,
    Whisper = 7,
    Announcement = 8,
    TextObjectWhisper = 9,
    TextObject = 10,
    TextObjectAnnouncement = 11,
};

struct TextMessage {
    int variant = 0;     // 0 message only, 1 author + message, 2 message + parameters (translated)
    TextType type = TextType::Raw; // the variant's message type, as its TextPacketType value
    std::string author;  // variant 1
    std::string message; // may be a translation key (variant 2) and carry § codes
    std::vector<std::string> params;
    bool localize = false;
};
bool readText(porta::ReadOnlyBinaryStream& r, TextMessage& out);

struct MobEquipment {
    uint64_t runtimeId = 0;
    ItemStack item;
    uint8_t slot = 0, selectedSlot = 0, container = 0;
};
bool readMobEquipment(porta::ReadOnlyBinaryStream& r, MobEquipment& out);
std::string writeMobEquipment(const MobEquipment& m);

// MobArmorEquipment: everything an actor wears, all at once (head, torso, legs, feet, and the body
// slot: a horse's or wolf's armour).
struct MobArmorEquipment {
    uint64_t runtimeId = 0;
    ItemStack head, torso, legs, feet, body;
};
bool readMobArmorEquipment(porta::ReadOnlyBinaryStream& r, MobArmorEquipment& out);

// DeathInfo: the cause of death, an untranslated key ("death.attack.mob") with its parameters.
struct DeathInfo {
    std::string cause;
    std::vector<std::string> params;
};
bool readDeathInfo(porta::ReadOnlyBinaryStream& r, DeathInfo& out);

// Respawn: the server finds a spawn point (SearchingForSpawn), the client says it's ready
// (ClientReadyToSpawn, from the death screen's Respawn button), the server places it (ReadyToSpawn).
enum class RespawnState : uint8_t { SearchingForSpawn = 0, ReadyToSpawn = 1, ClientReadyToSpawn = 2 };
struct Respawn {
    porta::Vec3 position{0, 0, 0};
    RespawnState state = RespawnState::SearchingForSpawn;
    uint64_t runtimeId = 0;
};
bool readRespawn(porta::ReadOnlyBinaryStream& r, Respawn& out);
std::string writeRespawn(const Respawn& p);

// ModalFormRequest: a server form to show — its id and the form as JSON ("form": a list of buttons,
// "modal": two buttons, "custom_form": a list of controls).
struct ModalFormRequest {
    uint32_t id = 0;
    std::string json;
};
bool readModalFormRequest(porta::ReadOnlyBinaryStream& r, ModalFormRequest& out);
// ModalFormResponse: the player's answer to form `id` as JSON (a button index, true / false, the custom
// form's values), or none and why (the player closed it, or was busy with another screen).
enum class FormCancelReason : uint8_t { UserClosed = 0, UserBusy = 1 };
std::string writeModalFormResponse(uint32_t id, const std::optional<std::string>& json,
                                   std::optional<FormCancelReason> cancel);

// SpawnParticleEffect: a data-driven effect by identifier at a position (or on an actor), with
// the MoLang variables it starts with (a JSON list: [{"name": "variable.x", "value": {"type":
// "float", "value": 1}}, ...]; "vec3" values are {"x", "y", "z"}).
struct ParticleEffectSpawn {
    uint8_t dimension = 0;
    int64_t actorUniqueId = -1; // -1: none
    porta::Vec3 position{0, 0, 0};
    std::string effect;
    std::vector<std::pair<std::string, double>> variables; // "variable.x" / vec3 as ".x" ".y" ".z"
};
bool readSpawnParticleEffect(porta::ReadOnlyBinaryStream& r, ParticleEffectSpawn& out);

// SetTitle: the title / subtitle / action bar text, or the fade times (ticks).
enum class TitleType : int32_t {
    Clear = 0,
    Reset,
    Title,
    Subtitle,
    Actionbar,
    Times,
    TitleTextObject,
    SubtitleTextObject,
    ActionbarTextObject
};
struct SetTitle {
    TitleType type = TitleType::Clear;
    std::string text;
    int32_t fadeIn = 0, stay = 0, fadeOut = 0;
};
bool readSetTitle(porta::ReadOnlyBinaryStream& r, SetTitle& out);

// PlaySound: a sound_definitions name at a position (block coordinates x8 on the wire), with its
// volume, pitch and loop count; the server sound handle and playback offset are optional.
struct PlaySound {
    std::string name;
    porta::Vec3 position{0, 0, 0};
    float volume = 1, pitch = 1;
    int32_t loops = 0;
    bool bypassRange = false;
};
bool readPlaySound(porta::ReadOnlyBinaryStream& r, PlaySound& out);
// LevelSoundEvent: a gameplay sound the client looks up itself (sounds.json): the event ("hurt",
// "break", "step"), where, its data (a block's runtime id for block events), the actor whose sounds
// apply, whether a baby's, whether heard everywhere (placed beside the listener). In this protocol
// the event is its name (SoundEventIdentifier, a string); `eventId` is set instead when a server
// sends the older numeric form.
struct LevelSoundEvent {
    std::string event;
    int64_t eventId = -1;
    porta::Vec3 position{0, 0, 0};
    int32_t data = -1;
    std::string actor;
    bool baby = false, global = false;
    int64_t actorUniqueId = -1;
};
bool readLevelSoundEvent(porta::ReadOnlyBinaryStream& r, LevelSoundEvent& out);

// LevelEvent: a world event at a position (sounds 1000+, particles
// 2000+, cauldrons 3500+, block cracking 3600+; weather 3001-3004; a legacy particle when the id has
// 0x4000 set, its type in the low bits) with an event-specific int.
struct LevelEvent {
    int32_t event = 0;
    porta::Vec3 position{0, 0, 0};
    int32_t data = 0;
};
bool readLevelEvent(porta::ReadOnlyBinaryStream& r, LevelEvent& out);
inline constexpr int32_t kLevelEventStartRain = 3001;
inline constexpr int32_t kLevelEventStopRain = 3003;
// StopSound: one sound by name, or everything (and the legacy music flag).
struct StopSound {
    std::string name;
    bool all = false, music = false;
};
bool readStopSound(porta::ReadOnlyBinaryStream& r, StopSound& out);

// PrimitiveShapes: the script API's debug drawer — shapes the server adds, moves or removes by id
// (a shape without a type is removed). Every field but the id is optional on the wire (a bool, then
// the value); of a text shape's options only the background is.
struct PrimitiveShape {
    enum class Type : uint8_t { Line, Box, Sphere, Circle, Text, Arrow, Cylinder, Pyramid, Ellipsoid, Cone };
    uint64_t id = 0;
    std::optional<Type> type;            // none: remove the shape
    porta::Vec3 location{0, 0, 0};
    float scale = 1;
    porta::Vec3 rotation{0, 0, 0};
    std::optional<float> timeLeft;       // seconds; none = until removed
    std::optional<float> maxRenderDistance;
    uint32_t color = 0xFFFFFFFF;         // ARGB
    int32_t dimension = 0;
    std::optional<int64_t> attachedTo;   // an actor's unique id: location is relative to it
    // Type data.
    porta::Vec3 end{0, 0, 0};                   // line / arrow end, box bound
    std::string text;
    std::optional<uint32_t> textBackground; // ARGB
    bool depthTest = false;
};
bool readPrimitiveShapes(porta::ReadOnlyBinaryStream& r, std::vector<PrimitiveShape>& out);

// VoxelShapes: the server's registry of block shapes (vanilla's walls, panes, ... and its custom
// ones): each a grid of solid cells between per-axis cell boundaries, and a name → index map.
struct VoxelShape {
    uint8_t sizeX = 0, sizeY = 0, sizeZ = 0;
    std::vector<uint8_t> cells;        // solid / empty per cell
    std::vector<float> xs, ys, zs;     // cell boundaries along each axis
};
struct VoxelShapes {
    std::vector<VoxelShape> shapes;
    std::unordered_map<std::string, uint16_t> names; // shape name → index into `shapes`
    uint16_t customCount = 0;
};
bool readVoxelShapes(porta::ReadOnlyBinaryStream& r, VoxelShapes& out);

// LocatorBar: waypoints added / updated / removed by UUID; each field after the update flag is
// optional (a bool, then the value). Decoded from the captures (the docs list them plainly).
struct Waypoint {
    enum class Action : uint8_t { None, Add, Remove, Update };
    uint64_t uuidHigh = 0, uuidLow = 0;
    Action action = Action::None;
    uint32_t updateFlags = 0;
    std::optional<bool> visible;
    std::optional<porta::Vec3> position;
    int32_t dimension = 0;
    std::optional<std::string> texture;
    std::optional<porta::Vec2> iconSize;
    std::optional<uint32_t> color; // ARGB
    std::optional<int64_t> actor;  // follows this actor
};
bool readLocatorBar(porta::ReadOnlyBinaryStream& r, std::vector<Waypoint>& out);

// SetHud: hide HUD elements, or reset them to shown.
enum class HudElement : int32_t {
    PaperDoll,
    Armor,
    ToolTips,
    TouchControls,
    Crosshair,
    HotBar,
    Health,
    ProgressBar,
    Hunger,
    AirBubbles,
    HorseHealth,
    StatusEffects,
    ItemText,
    Count
};
struct SetHud {
    std::vector<HudElement> elements;
    bool hide = false; // else: reset (shown)
};
bool readSetHud(porta::ReadOnlyBinaryStream& r, SetHud& out);

// UpdateAbilities: a player's permissions and ability layers. Each layer sets the abilities in its
// `set` mask to the matching bits of `values` (bit = AbilitiesIndex).
enum class Ability : int {
    Build = 0,
    Mine,
    DoorsAndSwitches,
    OpenContainers,
    AttackPlayers,
    AttackMobs,
    OperatorCommands,
    Teleport,
    Invulnerable,
    Flying,
    MayFly,
    Instabuild,
    Lightning,
    FlySpeed,
    WalkSpeed,
    Muted,
    WorldBuilder,
    NoClip,
    PrivilegedBuilder,
    VerticalFlySpeed
};
struct AbilityLayer {
    uint16_t type = 0;
    uint32_t set = 0, values = 0;
    float flySpeed = 0.05f, verticalFlySpeed = 1.0f, walkSpeed = 0.1f;
};
struct Abilities {
    int64_t target = 0;
    int8_t playerPermissions = 0;
    uint8_t commandPermissions = 0;
    std::vector<AbilityLayer> layers;
    // The abilities after the layers, later ones overriding the bits they set.
    bool has(Ability a) const;
};
bool readUpdateAbilities(porta::ReadOnlyBinaryStream& r, Abilities& out);

// UpdateAdventureSettings.
struct AdventureSettings {
    bool noPvM = false, noMvP = false, immutableWorld = false, showNameTags = true, autoJump = true;
};
bool readUpdateAdventureSettings(porta::ReadOnlyBinaryStream& r, AdventureSettings& out);

// A player's skin as PlayerList / PlayerSkin carry it (SerializedSkin).
struct Skin {
    std::string id, resourcePatch, geometry, fullId, capeId;
    uint32_t width = 0, height = 0;
    std::string image; // RGBA8, width * height * 4
    uint32_t capeWidth = 0, capeHeight = 0;
    std::string capeImage;
    uint8_t armSize = 0; // persona::ArmSize: 0 slim, 1 wide
    bool persona = false;
};
bool readSkin(porta::ReadOnlyBinaryStream& r, Skin& out);

// PlayerList: players added (with their skin) or removed, by UUID.
struct PlayerListEntry {
    bool add = true;
    uint64_t uuidHigh = 0, uuidLow = 0;
    int64_t uniqueId = 0;
    std::string name, xuid, playFabId, platformId;
    int32_t buildPlatform = 0;
    Skin skin;
    bool teacher = false, host = false, subClient = false;
    uint32_t color = 0;
};
bool readPlayerList(porta::ReadOnlyBinaryStream& r, std::vector<PlayerListEntry>& out);

// PlayerSkin: a player (by UUID) now wears another skin.
struct PlayerSkinChange {
    uint64_t uuidHigh = 0, uuidLow = 0;
    Skin skin;
};
bool readPlayerSkin(porta::ReadOnlyBinaryStream& r, PlayerSkinChange& out);

// AvailableCommands: the commands the player may run, with their overloads' parameters (enum
// indices resolved). Decoded from a capture, exactly: as documented except the permission level, a
// string ("any").
struct CommandParam {
    std::string name;
    std::string type;               // an enum's name, or the basic type ("int", "target", ...)
    std::vector<std::string> values; // an enum parameter's values
    std::string softEnum;            // a soft enum parameter's enum (its values change: UpdateSoftEnum)
    bool optional = false;
};
struct CommandInfo {
    std::string name, description, permission;
    std::vector<std::string> aliases;
    std::vector<std::vector<CommandParam>> overloads;
};
// `softEnums`: the soft enums' values by name, when wanted.
bool readAvailableCommands(porta::ReadOnlyBinaryStream& r, std::vector<CommandInfo>& out,
                           std::map<std::string, std::vector<std::string>>* softEnums = nullptr);

// UpdateSoftEnum: a soft enum's values added to, removed from or replaced.
struct SoftEnumUpdate {
    enum Type : uint8_t { Add = 0, Remove = 1, Replace = 2 };
    std::string name;
    std::vector<std::string> values;
    uint8_t type = Replace;
};
bool readUpdateSoftEnum(porta::ReadOnlyBinaryStream& r, SoftEnumUpdate& out);

// The item form recipes and the creative inventory use (NetworkItemInstanceDescriptor): a zigzag
// id (the ItemRegistry's), then — written even for an empty one — count, aux, block runtime id and
// the user data blob.
struct ItemInstance {
    int32_t id = 0;
    uint16_t count = 0;
    uint32_t aux = 0;
    int32_t blockRuntimeId = 0;
    std::string userData;
    bool empty() const { return id == 0; }
};
bool readItemInstance(porta::ReadOnlyBinaryStream& r, ItemInstance& out);
// The stack of `count` such items, as a container slot holds one (no net id yet).
ItemStack stackOf(const ItemInstance& item, int count);

// CraftingData: the server's recipes. Decoded from a capture to the last byte; where the 2193 docs
// and the wire differ: an ingredient's descriptor is the variant type (uvarint), then its key as a
// string ("name") and fields — an empty one a varint (aux) and no key — and the stack size a zigzag
// varint; the unlocking requirement is optional (a bool, then the context as a zigzag varint and its
// ingredients).
struct RecipeIngredient {
    std::string item; // "minecraft:oak_planks" / a tag / "" (empty cell)
    int32_t aux = 0;  // the item's data value; kAnyAux takes every one
    int32_t count = 1;
    bool isTag = false; // `item` names an item tag ("minecraft:planks"): any item carrying it
    static constexpr int32_t kAnyAux = 32767;
};
struct Recipe {
    std::string id, tag; // tag: the station ("crafting_table", "furnace", ...)
    bool shaped = false;
    int32_t width = 0, height = 0;
    std::vector<RecipeIngredient> ingredients;
    std::vector<ItemInstance> results;
    uint32_t netId = 0;
};
bool readCraftingData(porta::ReadOnlyBinaryStream& r, std::vector<Recipe>& out, bool& clear);

// CreativeContent: the creative inventory — groups (each in a category), then entries (net id, item,
// group index).
enum class CreativeCategory : uint8_t {
    All = 0,
    Construction = 1,
    Nature = 2,
    Equipment = 3,
    Items = 4,
    CommandOnly = 5
};
struct CreativeItem {
    uint32_t netId = 0;
    ItemInstance item;
    uint32_t group = 0;
    CreativeCategory category = CreativeCategory::All; // its group's
};
bool readCreativeContent(porta::ReadOnlyBinaryStream& r, std::vector<CreativeItem>& out);

// TrimData: armour trim patterns (item, pattern id) and materials (id, colour, item).
struct TrimData {
    std::vector<std::pair<std::string, std::string>> patterns;
    std::vector<std::array<std::string, 3>> materials;
};
bool readTrimData(porta::ReadOnlyBinaryStream& r, TrimData& out);

// GameRulesChanged: rules by name — editable flag, type (1 bool, 2 int, 3 float), value.
struct GameRule {
    std::string name;
    int type = 1;
    bool boolValue = false;
    int32_t intValue = 0;
    float floatValue = 0;
};
bool readGameRules(porta::ReadOnlyBinaryStream& r, std::vector<GameRule>& out);

// SyncWorldClocks: the world's clocks (the overworld's day is one), which a server syncs instead of
// sending SetTime. A registry names each clock by id once; states then follow by id alone. (The
// other kinds add and remove a clock's named times of day, which nothing here reads.)
struct WorldClock {
    uint64_t id = 0;
    std::string name; // a registry's ("minecraft:overworld"); empty in a state
    int32_t time = 0; // ticks
    bool isPaused = false;
};
struct WorldClockSync {
    enum class Kind : uint32_t { State = 0, Registry = 1, AddMarkers = 2, RemoveMarkers = 3 };
    Kind kind = Kind::State;
    std::vector<WorldClock> clocks;
};
bool readSyncWorldClocks(porta::ReadOnlyBinaryStream& r, WorldClockSync& out);

// SetDisplayObjective: show an objective in a display slot ("sidebar", "list", "belowname"); an
// empty objective name clears the slot. Sort order: 0 ascending, 1 descending.
struct SetDisplayObjective {
    std::string slot, objective, displayName, criteria;
    int32_t sortOrder = 1;
};
bool readSetDisplayObjective(porta::ReadOnlyBinaryStream& r, SetDisplayObjective& out);
// RemoveObjective: the objective's name.
bool readRemoveObjective(porta::ReadOnlyBinaryStream& r, std::string& out);

// SetScore: scores changed or removed, each for a scoreboard id (a score holder) — a player, an
// entity (by unique id) or a fake player (a name). A removal without an objective resets the
// holder's scores on every objective.
struct ScoreEntry {
    enum class Action : uint8_t { Remove, ChangePlayer, ChangeEntity, ChangeFakePlayer };
    Action action = Action::Remove;
    int64_t id = 0;
    std::string objective;
    bool allObjectives = false; // a removal with no objective
    int32_t score = 0;
    int64_t uniqueId = 0;  // a player or entity holder
    std::string fakeName;  // a fake player holder
};
bool readSetScore(porta::ReadOnlyBinaryStream& r, std::vector<ScoreEntry>& out);

// SetScoreboardIdentity: score holders bound to players (or unbound, `remove`).
struct ScoreboardIdentity {
    int64_t id = 0;
    std::optional<int64_t> player; // the player's unique id (absent on a removal)
};
bool readSetScoreboardIdentity(porta::ReadOnlyBinaryStream& r, bool& remove, std::vector<ScoreboardIdentity>& out);

// BiomeDefinitionList: every biome the world uses, by name (an index into the string list that ends
// the packet), with its climate. A vanilla biome's id is 0xFFFF on the wire (it keeps its built-in
// id); a custom one carries the id its chunks use. Tags and the client-side generation data are
// optionals (a bool, then the value); a definition with generation data can't be read past (its
// layout isn't modelled), so such a packet fails.
struct BiomeDefinition {
    std::string name;
    std::optional<uint16_t> id; // absent: the vanilla id for the name
    float temperature = 0.0f, downfall = 0.0f, foliageSnow = 0.0f, depth = 0.0f, scale = 0.0f;
    int32_t mapWaterColor = 0; // ARGB
    bool rain = false;
};
bool readBiomeDefinitionList(porta::ReadOnlyBinaryStream& r, std::vector<BiomeDefinition>& out);

// PlayerFog: the fog stack the server's /fog command builds, bottom first (fog definition ids).
bool readPlayerFog(porta::ReadOnlyBinaryStream& r, std::vector<std::string>& out);

// PlayerAction (the actions not carried in PlayerAuthInput's block actions).
inline constexpr int32_t kPlayerActionRespawn = 7;
inline constexpr int32_t kPlayerActionStopSleeping = 6; // leave the bed
// A change of dimension is over: the server says so once the new one's first chunks are out, and
// takes the player's movement again only after hearing the same back.
inline constexpr int32_t kPlayerActionDimensionChangeDone = 14;
// The sleeping players' count (LevelEvent SleepingPlayers).
inline constexpr int32_t kLevelEventSleepingPlayers = 9801;
std::string writePlayerAction(uint64_t runtimeId, int32_t action);

} // namespace navigli
