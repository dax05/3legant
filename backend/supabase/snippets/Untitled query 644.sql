SELECT
    id,
    first_name,
    last_name,
    phone,
    created_at,
    updated_at,
    deleted_at
FROM public.user_profiles
ORDER BY created_at DESC
LIMIT 5;