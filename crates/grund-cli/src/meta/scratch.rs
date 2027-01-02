use super::{Leaf, read, write};

pub(super) const LEAVES: &[Leaf] = &[
    write(
        "volume scratch restore",
        "grund.volume.v1.ScratchCopy",
        &["grund.volume.v1.ScratchCopyService/RestoreScratchCopy"],
        &[
            "grund volume scratch restore shop-db-data --stack shop-rehearsal",
            "grund volume scratch restore shop-db-data --stack shop-rehearsal --as shop-db-copy --point SNAPSHOT --ttl 4h",
        ],
    ),
    read(
        "volume scratch list",
        "grund.volume.v1.ListScratchCopiesResponse",
        &["grund.volume.v1.ScratchCopyService/ListScratchCopies"],
        &[
            "grund volume scratch list",
            "grund volume scratch list --output json",
        ],
    ),
    write(
        "volume scratch renew",
        "grund.volume.v1.ScratchCopy",
        &["grund.volume.v1.ScratchCopyService/RenewScratchCopy"],
        &["grund volume scratch renew shop-db-copy --ttl 2d"],
    ),
    Leaf {
        destructive: true,
        ..write(
            "volume scratch discard",
            "grund.volume.v1.ScratchCopy",
            &["grund.volume.v1.ScratchCopyService/DiscardScratchCopy"],
            &["grund volume scratch discard shop-db-copy --yes"],
        )
    },
];
