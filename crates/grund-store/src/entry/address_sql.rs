macro_rules! with_desired {
    ($stacks:literal, $query:literal) => {
        concat!(
            "WITH desired AS MATERIALIZED (SELECT organisation_id, stack_id, name, live, first_at, \
               revision->>'public_service' AS public_service, revision->'services' AS services \
             FROM (SELECT organisation_id, stack_id, name, status NOT IN ('deleted','deleting') AS live, \
                     state #> ARRAY['revisions', state->>'desired_revision'] AS revision, \
                     (state #>> '{revisions,1,created_at}')::timestamptz AS first_at \
                   FROM grund_stacks WHERE ",
            $stacks,
            " OFFSET 0) extracted) ",
            $query
        )
    };
}

macro_rules! member_of {
    () => {
        " LEFT JOIN grund_stack_members member ON member.organisation_id=a.organisation_id AND member.app_id=a.app_id \
          LEFT JOIN desired stack ON stack.organisation_id=member.organisation_id AND stack.stack_id=member.stack_id "
    };
}

macro_rules! address_name {
    () => {
        "(CASE WHEN stack.public_service=member.service THEN stack.name ELSE a.name END)"
    };
}

macro_rules! addressed {
    () => {
        "(member.app_id IS NULL OR (stack.live AND (stack.public_service=member.service \
           OR EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE( \
             stack.services->member.service->'release'->'spec'->'ports', '[]'::jsonb)) port \
             WHERE port->>'public'='true'))))"
    };
}
