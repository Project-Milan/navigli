#include "navigli/item_stack_request.hpp"

namespace navigli {

namespace {

// ItemStackRequestSlotInfo: the container (FullContainerName: the enum, then an absent dynamic id),
// the slot, the net id variant — a little-endian int32 as a 2193 server reads it (its decode of a
// varint id came out as the 4 bytes from there), not the docs' signed varint.
void writeSlot(porta::BinaryStream& w, const StackSlot& s) {
    w.writeByte(static_cast<uint8_t>(s.container));
    w.writeBool(false);
    w.writeByte(s.slot);
    w.writeInt(s.netId);
}

// Where an action stands among the union's alternatives: the first five as their type; the crafts
// come after two alternatives fewer than their type numbers count.
uint32_t alternativeIndex(StackActionType type) {
    constexpr uint32_t kCraftAlternativesBelowType = 2;
    const bool isCraft = type == StackActionType::CraftRecipe || type == StackActionType::CraftCreative;
    return static_cast<uint32_t>(type) - (isCraft ? kCraftAlternativesBelowType : 0);
}

} // namespace

std::string writeItemStackRequest(const std::vector<StackRequest>& requests) {
    porta::BinaryStream w;
    w.writeUnsignedVarInt(static_cast<uint32_t>(requests.size()));
    for (const StackRequest& q : requests) {
        w.writeVarInt(q.id);
        w.writeUnsignedVarInt(static_cast<uint32_t>(q.actions.size()));
        for (const StackAction& a : q.actions) {
            // The action list is a union: each entry's control id (its alternative's index in the
            // docs' list) as an unsigned varint, then the type byte.
            w.writeUnsignedVarInt(alternativeIndex(a.type));
            w.writeByte(static_cast<uint8_t>(a.type));
            switch (a.type) {
            case StackActionType::CraftRecipe:
            case StackActionType::CraftCreative:
                w.writeUnsignedVarInt(a.craftNetId);
                w.writeByte(a.amount);
                break;
            case StackActionType::Take:
            case StackActionType::Place:
                w.writeByte(a.amount);
                writeSlot(w, a.source);
                writeSlot(w, a.destination);
                break;
            case StackActionType::Swap:
                writeSlot(w, a.source);
                writeSlot(w, a.destination);
                break;
            case StackActionType::Drop:
                w.writeByte(a.amount);
                writeSlot(w, a.source);
                w.writeBool(a.randomly);
                break;
            case StackActionType::Destroy:
            case StackActionType::Consume:
                w.writeByte(a.amount);
                writeSlot(w, a.source);
                break;
            }
        }
        w.writeUnsignedVarInt(0); // strings to filter
        w.writeInt(0);            // their origin (TextProcessingEventOrigin unknown)
    }
    return w.take();
}

bool readItemStackResponse(porta::ReadOnlyBinaryStream& r, std::vector<StackResponse>& out) {
    const uint32_t n = r.getUnsignedVarInt();
    for (uint32_t i = 0; i < n && !r.overflowed(); ++i) {
        StackResponse s;
        s.result = r.getByte();
        s.id = r.getVarInt();
        // The containers: an optional, its value written only on success.
        if (r.getBool()) {
            const uint32_t nc = r.getUnsignedVarInt();
            for (uint32_t c = 0; c < nc && !r.overflowed(); ++c) {
                StackResponseContainer ct;
                ct.container = static_cast<UiContainer>(r.getByte());
                if (r.getBool()) (void)r.getUnsignedInt(); // dynamic id
                const uint32_t ns = r.getUnsignedVarInt();
                for (uint32_t k = 0; k < ns && !r.overflowed(); ++k) {
                    StackResponseSlot sl;
                    sl.requestedSlot = r.getByte();
                    sl.slot = r.getByte();
                    sl.amount = r.getByte();
                    if (r.getBool()) sl.netId = r.getVarInt(); // present when amount > 0
                    sl.customName = r.getString();
                    (void)r.getString(); // the name as filtered (redacted)
                    sl.durabilityCorrection = r.getVarInt();
                    ct.slots.push_back(std::move(sl));
                }
                s.containers.push_back(std::move(ct));
            }
        }
        out.push_back(std::move(s));
    }
    return !r.overflowed();
}

} // namespace navigli
