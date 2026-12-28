"""Every number of WWAP Mesh, each in one place beside its rule.

A changed rule is a change here, or in the one function that names the same rule. The
other modules contain no numbers of the protocol. Section 12 of mesh.md says which values are fixed
for everybody (marked "fixed") and which are starting values that a node can change alone.
"""
from ..records import DAY

MINUTE = 60

# Objects, files and lists. MSH-001, MSH-004, MSH-005. Fixed
MAX_OBJECT_BYTES = 262_144
PIECE_BYTES = MAX_OBJECT_BYTES
TILE_NAMES = 16

# Keys and regions. MSH-002, MSH-003. Fixed
KEY_LABEL = "wwap.key/1"
KEY_BYTES = 64
MAX_BITS = 8 * KEY_BYTES
WITNESS_SUBJECTS_LISTED = 16

# Replacement and withdrawal. MSH-006, MSH-007. Fixed
RECORD_LIFE = 90 * DAY
MARK_LIFE = 90 * DAY

# Messages. MSH-019, MSH-021, MSH-022. Fixed
MAX_PUT_OBJECTS = 16
MAX_TERM_EVIDENCE = 80
MAX_PUT_BYTES = 1_048_576
NEAR_PLACES = 16

# Address groups. Section 2
GROUP_BITS_IPV4 = 16
GROUP_BITS_IPV6 = 28
GROUP_LIMIT = 2
GROUPS_WITHOUT_LIMIT = 8                    # a node whose contacts lie in fewer groups applies no limit

# Fitting nodes. Section 2
FITTING_BITS = 2                            # a region this much wider than the reference still fits

# Whom to name in `near`. MSH-020
NEAR_ANSWERED_WITHIN = DAY
NEAR_LONGEST_KNOWN = 8                      # places for the half that is known longest

# Joining: attempts to connect. MSH-028
ATTEMPTS_AT_ONCE = 8
ATTEMPT_SILENCE = 10
ATTEMPT_LONGEST = 600
RETRY_FIRST = 30
RETRY_LONGEST = 3_600
FIRST_ATTEMPT_WITHIN = 60
# Attempts at one host that are open or failed, but not those to a node that was proved there. MSH-028, section 12. Fixed
HOST_ATTEMPTS_WINDOW = DAY
ADDRESS_ATTEMPTS_APART = 600                # at one address: name, port and path
ADDRESS_ATTEMPTS = 3
HOST_ATTEMPTS_OPEN = 4                      # at the whole host, at once
HOST_ATTEMPTS = 5
HOST_ATTEMPTS_FOR_A_PROOF = 3               # more for each different identity that was proved there in the window
HOST_ATTEMPTS_MOST = 32
# An address that a person typed in or got on a card follows the row "Retry of one contact" for so long. Next edition
PERSON_ADDRESS_FOR = DAY

# Joining: candidates, the nodes that were named and not yet proven. MSH-028
CANDIDATES = 1_024
CANDIDATES_OF_ONE_SOURCE = 256
# All nodes that nobody introduced share the places of one source. It never counts as an introduction. MSH-025 and
# MSH-028
NO_SOURCE = ""
# Outside carriers and the web, when switched on. MSH-025
OUTSIDE_WAYS_AFTER = 60

# Contacts. MSH-027, MSH-029, MSH-032
CONTACT_LIVE = 30 * MINUTE
FORMER_CONTACTS = 1_024
FORMER_CONTACT_LIFE = 400 * DAY
OWN_LIST_PLACES = 48
NEIGHBOUR_LIST_PLACES = 16
PLACES_WITHOUT_REGION = 32
FAILURES_TO_LEAVE = 3
FAILURES_OVER = 10 * MINUTE

# The test for the state `joined`. MSH-027
JOINED_CONTACTS = 4
JOINED_GROUPS = 3
JOINED_SOURCES = 2
JOINED_READ_BACK_FROM = 3
JOINED_READ_BACK_WITHIN = DAY

# Lookup. MSH-033
LOOKUP_PATHS = 8
LOOKUP_NODES = 64
LOOKUP_FROM_ONE_GROUP = 2                   # `L` at the start
LOOKUP_COVERING = 8
LOOKUP_GROUPS = 8
LOOKUP_WITHOUT_NEWER = 8                    # answers after the last one with a higher revision
LOOKUP_EXTRA_BITS = 8                       # bits of the key beyond the region of the node that is asked

# Publishing. MSH-035
COPIES = 8
COPY_GROUPS = 4
NEW_ADDRESS_APART = 600
SIGN_AGAIN_FROM = 1 / 4                     # parts of the life of the record
SIGN_AGAIN_UNTIL = 1 / 2

# The one timer. MSH-036
REGION_GAP = 3_600
WAIT = (30, 90)
WAIT_FEW_CONTACTS = (5, 15)
FEW_CONTACTS = 4
ACTION_BYTES = 262_144
ACTION_BYTES_FEW_CONTACTS = 65_536
FORMER_CONTACT_TURN = 12                    # one turn in 12 of the last task tries a former contact
# A new node. MSH-036
NEW_NODE_ACTIONS = 12
NEW_NODE_WAIT = (1, 3)
NEW_NODE_COPIES = 4                         # with fewer known copies under one of its own keys it is still new
NEW_NODE_AGAIN_AFTER = 3_600                # a node that starts again within an hour goes on counting
SLOW_LINK_BITS = 50_000
SLOW_LINK_PART = 0.02

# Holding back and copying. MSH-037
COMPLETE_FROM_NODES = 2
COMPLETE_AFTER = DAY
ALONE_FOR = DAY

# Healing. MSH-038
CHECK_ASKS = 8
THIN = 12
VERY_THIN = 4
VERY_THIN_CHECKS = 3
NARROW_ABOVE = 32
WHOLE_SPACE_BELOW = 32                      # a new node that knows fewer nodes takes /0

# Places of a holder. MSH-039
PLACES_FOR_ONE_KEY = 1_024
PLACES_FOR_ONE_ISSUER = 16
PLACES_FOR_ONE_GROUP = 16
UNREACHABLE_LISTING = 7 * DAY
UNDATED_RECORD_LIFE = 90 * DAY

# Copies of files. MSH-043
WANTED_KEEPERS = 3

# Heads of a book. MSH-044, MSH-065
BOOK_TERMS = 1_024
HEAD_APART = 600
UNCONNECTED_OF_ONE_GROUP = 1
UNCONNECTED_OF_ONE_BOOK = 16
READ_HEADS_FROM = 2

# Feeds. MSH-013
FEED_NOTICES_KEPT = 1_024

# Clocks. MSH-031
CLOCK_JUMP = 300
CLOCK_NOT_TRUSTED_AFTER = DAY               # a node that was off for longer asks its contacts first. Next edition

# Parcels and bundles. MSH-045, MSH-046, MSH-051
PARCEL_LIFE = 30 * DAY
PARCEL_AHEAD = 2_592_300                    # the same with 300 seconds for another clock
MAX_PARCEL_FRAME = 190_000
MAILBOX_PART_OF_ONE_GROUP = 4               # a quarter of the space of a recipient
BUNDLE_HOPS = 32

# Leaving. MSH-053
LEAVING_WITHIN = 60                         # used by the node in wwaa.mesh

# Hosts never used from a remote record in the mesh `public`. MSH-028
PUBLIC_MESH = "public"
FORBIDDEN_NETWORKS = (
    "0.0.0.0/8", "::/128",                              # this host
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",    # private
    "100.64.0.0/10",                                    # shared
    "127.0.0.0/8", "::1/128",                           # loopback
    "169.254.0.0/16", "fe80::/10",                      # link-local
    "224.0.0.0/4", "ff00::/8")                          # multicast
PRIVATE_NETWORKS = (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "100.64.0.0/10")
# IPv6 addresses that count as the IPv4 address in their last 32 bits. Section 2
IPV4_IN_IPV6 = ("::ffff:0:0/96", "64:ff9b::/96")

# Bounds of this package, where mesh.md leaves a limit to the node. They are not protocol.
# Hosts of which the attempts of a day are counted. 8 attempts at once that last 10 s each make 69,120 a day
HOSTS_REMEMBERED = 131_072
PROOFS_REMEMBERED = 4_096                    # nodes with the address at which they were proved, MSH-028
ATTEMPTS_FOR_ONE_CANDIDATE = 3              # then it leaves the list
SLOTS_REMEMBERED = 1_048_576                # marks and records of one holder. Beyond it, nothing new is taken
RESERVE = 8                                 # one part in 8 of the store is only for revocations and withdrawals
TILES_OF_ONE_BOOK = 1_024                   # tiles that a holder keeps to compare the heads of a book, 1 MiB
PARCELS_REMEMBERED = 16_384                 # names of delivered parcels for one recipient, until they expire
NAMES_TO_COMPARE = 65_536                   # names to hash while looking for the parcels of one `delivered`
ADDRESSES_REMEMBERED = 16_384               # addresses and groups with a count of their own in one `Allowance`
SHARE_OF_ONE_GROUP = 4                      # an address group may use as much as 4 addresses

# Advisories kept per followed issuer (MSH-071).
MAX_ADVISORIES = 1024

# Refusal lists and reports (MSH-066 to MSH-070).
MAX_LIST_BYTES = 16_777_216
MAX_LIST_LIFE = 400 * DAY
MAX_REPORT_BYTES = 16_384
OMISSIONS_PER_KEY = 1024
LISTS_NAMED = 8
REVIEW_ABOVE = 16
REVIEW_FRACTION = 20
REPORT_ROOM = 256
REPORT_LIFE = 30 * DAY
REPORT_REFUSAL = 7 * DAY
OBJECTION_WINDOW = 300
