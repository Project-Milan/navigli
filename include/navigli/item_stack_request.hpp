// ItemStackRequest / ItemStackResponse: the server-authoritative inventory (the docs'
// ServerAuthInventory, "ItemStackNetManager"). The client asks for each transfer between container
// slots — take, place, swap, drop, destroy — names every slot by its UI container
// (ContainerEnumName) and the net id of the stack it holds, and predicts the result; the server
// answers each request by id with success (every touched slot's new count and net id) or an error,
// on which the client throws its prediction away.
//
// A net id variant is one signed varint: >= 0 a server-issued stack net id, negative odd the client
// request id that created the stack (a stack an unanswered request produced), negative even a legacy
// request id (developer_notes/us1404359).
#pragma once
#include "porta/binary_stream.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace navigli {

// ContainerEnumName: the UI containers a request names. Not the docs' list order: RecipeFood /
// RecipeBlocks / RecipeFurnaceItemsContainer were added as 64-66 (legacy_changelogs 944) but are
// listed after RecipeItemsContainer, so every name after them is 3 lower on the wire than its index
// there (a 2193 server names the player's inventory 29 in InventoryContent).
enum class UiContainer : uint8_t {
    Armor = 6,
    LevelEntity = 7, // a chest's, or an actor's container
    CombinedHotbarAndInventory = 12,
    CraftingInput = 13, // the crafting grid: the inventory's 2x2 or a crafting table's 3x3
    FurnaceFuel = 24,
    FurnaceIngredient = 25,
    FurnaceResult = 26,
    Hotbar = 28,
    Inventory = 29,
    ShulkerBox = 30,
    Offhand = 34,
    BlastFurnaceIngredient = 45,
    SmokerIngredient = 46,
    Barrel = 58,
    Cursor = 59,
    CreatedOutput = 60, // where a craft's result waits, within its request, to be taken
};

// The one slot of the created output container.
constexpr uint8_t kCreatedOutputSlot = 50;
// The crafting grid's slots, in the UI container: the inventory's four, then a crafting table's nine.
constexpr uint8_t kCraftingSlot2x2 = 28;
constexpr uint8_t kCraftingSlot3x3 = 32;

// CraftRecipe makes a recipe's result in the created output, CraftCreative a stack of a creative
// inventory item; the same request then takes or places it from there. Consume uses up an
// ingredient where it lies.
enum class StackActionType : uint8_t {
    Take = 0,
    Place = 1,
    Swap = 2,
    Drop = 3,
    Destroy = 4,
    Consume = 5,
    CraftRecipe = 12,
    CraftCreative = 14,
};

// ItemStackRequestSlotInfo.
struct StackSlot {
    UiContainer container = UiContainer::Inventory;
    uint8_t slot = 0;
    int32_t netId = 0; // the net id variant of the stack in the slot
    // The same slot, whatever is in it: netId is left out (not = default).
    bool operator==(const StackSlot& o) const { return container == o.container && slot == o.slot; }
};

struct StackAction {
    StackActionType type = StackActionType::Take;
    uint8_t amount = 0; // take / place / drop / destroy / consume; a craft: how many crafts
    StackSlot source, destination; // destination: take / place / swap
    bool randomly = false;         // drop: scatter the items (not thrown ahead)
    uint32_t craftNetId = 0;       // a craft: the recipe's net id, or the creative inventory entry's
};

struct StackRequest {
    int32_t id = 0; // the client request id: negative odd (-1, -3, ...)
    std::vector<StackAction> actions;
};
std::string writeItemStackRequest(const std::vector<StackRequest>& requests);

// ItemStackNetResult (0 = Success).
enum : uint8_t { kStackResultSuccess = 0 };

struct StackResponseSlot {
    uint8_t requestedSlot = 0, slot = 0, amount = 0;
    int32_t netId = 0; // 0 when the slot is empty
    std::string customName;
    int32_t durabilityCorrection = 0;
};
struct StackResponseContainer {
    UiContainer container = UiContainer::Inventory;
    std::vector<StackResponseSlot> slots;
};
struct StackResponse {
    uint8_t result = 0;
    int32_t id = 0;
    std::vector<StackResponseContainer> containers; // on success
    bool ok() const { return result == kStackResultSuccess; }
};
bool readItemStackResponse(porta::ReadOnlyBinaryStream& r, std::vector<StackResponse>& out);

} // namespace navigli
